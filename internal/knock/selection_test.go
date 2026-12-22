package knock

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"cilium-knock-controller/internal/grants"
)

func (b *recordingBackend) RenewKnock(_ context.Context, user string, ip netip.Addr) (time.Time, bool, error) {
	b.owner = user
	b.renewals++
	b.observed = ip
	return b.expiry, b.renewed, b.err
}

func (b *recordingBackend) Status(_ context.Context, user string, ip netip.Addr) (time.Time, bool, error) {
	b.owner = user
	b.reads++
	b.observed = ip
	return b.expiry, b.renewed, b.err
}

func (b *recordingBackend) SelectDuration(_ context.Context, user string, ip netip.Addr, d grants.Duration) (time.Time, bool, error) {
	b.writes++
	b.observed, b.selected = ip, d
	return b.expiry, !b.renewed && b.err == nil, b.err
}

const customTarget = "https://home.other.test:8443/start?tab=apps"

func configured(t *testing.T, b *recordingBackend) http.Handler {
	t.Helper()
	h, err := NewHandler(b, testProxy(),
		`{"knock.example.test":"`+customTarget+`","knock.other.test":"https://other.test/"}`, "1mo, 2w,1d")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestGetOnlyReadsStatus(t *testing.T) {
	for _, menu := range []bool{false, true} {
		for _, active := range []bool{false, true} {
			for _, accept := range []string{"text/html", "application/json", "*/*", ""} {
				b := &recordingBackend{renewed: active, expiry: time.Now().UTC()}
				h := newTestHandler(t, b)
				if menu {
					h = configured(t, b)
				}
				req := browserRequest("/")
				req.Header.Set("Sec-Fetch-Site", "cross-site")
				req.Header.Set("Accept", accept)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != 200 || w.Header().Get("Location") != "" || w.Header().Get(csrfHeader) == "" || b.granted.IsValid() || b.observed.String() != "2001:db8::1" || b.reads != 1 || b.writes != 0 || b.renewals != 0 {
					t.Fatalf("menu=%v active=%v accept=%q: HTTP %d, backend %+v", menu, active, accept, w.Code, b)
				}
				if accept == "text/html" {
					body := w.Body.String()
					if strings.Contains(body, `http-equiv="refresh"`) || strings.Contains(body, "Renew and continue") != active ||
						strings.Contains(body, `value="1mo"`) != (menu && !active) ||
						strings.Contains(body, `value="grant"`) != (!menu && !active) ||
						strings.Contains(body, b.expiry.Format(time.RFC3339Nano)) != active ||
						!strings.Contains(body, `name="csrf" value="`+w.Header().Get(csrfHeader)+`"`) {
						t.Fatalf("unexpected form: menu=%v active=%v", menu, active)
					}
					continue
				}
				var status struct {
					IP        netip.Addr
					Active    bool
					ExpiresAt *time.Time
				}
				if json.Unmarshal(w.Body.Bytes(), &status) != nil || status.IP != b.observed || status.Active != active || (status.ExpiresAt != nil) != active || (active && !status.ExpiresAt.Equal(b.expiry)) {
					t.Fatalf("unexpected status: %s", w.Body.String())
				}
			}
		}
	}
}

func selectionRequest(t *testing.T, h http.Handler, host, accept, body string) *http.Request {
	r := httptest.NewRequest("POST", "/", strings.NewReader(body))
	r.Host = host
	r.SetBasicAuth("user", testSecret)
	r.Header.Set("X-Forwarded-For", "198.51.100.19, 192.0.2.1")
	r.Header.Set("Accept", accept)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://"+host)
	addCSRF(t, h, r)
	return r
}

func TestConfiguredSubmit(t *testing.T) {
	for _, tc := range []struct {
		host, accept string
		wantCode     int
		destination  string
	}{
		{"knock.example.test", "text/html", 302, customTarget},
		{"knock.other.test", "text/html", 302, "https://other.test/"},
		{"unknown.test", "text/html", 200, ""},
		{"knock.example.test", "application/json", 201, ""},
	} {
		b := &recordingBackend{expiry: time.Now().UTC()}
		h := configured(t, b)
		req := selectionRequest(t, h, tc.host, tc.accept, "duration=2w")
		req.Header.Set("X-Forwarded-Host", "knock.other.test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.wantCode || w.Header().Get("Location") != tc.destination || b.selected.String() != "2w" || b.observed.String() != "198.51.100.19" || b.reads != 0 || b.renewals != 0 || b.granted.IsValid() {
			t.Fatalf("%+v: %d %s %+v", tc, w.Code, w.Header().Get("Location"), b)
		}
		if w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("response exposes referrer")
		}
		if tc.accept == "application/json" {
			if !json.Valid(w.Body.Bytes()) {
				t.Fatalf("bad JSON: %s", w.Body.String())
			}
			b.renewed = true
			repeat := httptest.NewRecorder()
			h.ServeHTTP(repeat, selectionRequest(t, h, tc.host, tc.accept, "duration=1d"))
			if repeat.Code != http.StatusOK || repeat.Header().Get("Location") != "" || repeat.Body.String() != w.Body.String() {
				t.Fatalf("unexpected repeat response: %d %s", repeat.Code, repeat.Body.String())
			}
		}
		if tc.accept == "text/html" && tc.destination == "" && !strings.Contains(w.Body.String(), "Access granted") {
			t.Fatal("missing local confirmation")
		}
	}
}

func TestConfiguredSubmitValidation(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		modify     func(*http.Request)
		status     int
	}{
		{"unlisted", "duration=3mo", nil, 400},
		{"default bypass", "action=grant", nil, 400},
		{"two actions", "duration=1d&action=renew", nil, 400},
		{"missing", "", nil, 400},
		{"duplicate", "duration=1d&duration=2w", nil, 400},
		{"extra", "duration=1d&target=https://example.test", nil, 400},
		{"invalid percent encoding", "duration=%zz", nil, 400},
		{"oversized", "duration=" + strings.Repeat("x", 1024), nil, 400},
		{"query", "duration=1d", func(r *http.Request) { r.URL.RawQuery = "duration=1d" }, 400},
		{"missing origin", "duration=1d", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"unknown origin", "duration=1d", func(r *http.Request) { r.Header.Set("Origin", "https://other.test") }, 403},
		{"null origin", "duration=1d", func(r *http.Request) {
			r.Header.Set("Origin", "null")
			r.Header.Set("Referer", "https://knock.example.test/")
		}, 403},
		{"origin path", "duration=1d", func(r *http.Request) { r.Header.Set("Origin", "https://knock.example.test/path") }, 403},
		{"two origins", "duration=1d", func(r *http.Request) { r.Header.Add("Origin", "https://knock.example.test") }, 403},
		{"referer other port", "duration=1d", func(r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Set("Referer", "https://knock.example.test:9443/")
		}, 403},
		{"referer same origin", "duration=1d", func(r *http.Request) {
			r.Header.Del("Origin")
			r.Header.Set("Referer", "https://KNOCK.EXAMPLE.TEST:443/")
		}, 201},
		{"missing authentication", "duration=1d", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"untrusted hop", "duration=1d", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "198.51.100.19, 192.0.2.2") }, 403},
		{"wrong body type", "duration=1d", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &recordingBackend{}
			h := configured(t, b)
			req := selectionRequest(t, h, "knock.example.test", "application/json", tc.body)
			if tc.modify != nil {
				tc.modify(req)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.status || (b.writes != 0) != (tc.status == 201) || b.renewals != 0 || b.reads != 0 || b.granted.IsValid() {
				t.Fatalf("got %d, backend %+v", w.Code, b)
			}
		})
	}
}

func TestConfiguredFailureKeepsVisitorLocal(t *testing.T) {
	b := &recordingBackend{err: errors.New("publish failed")}
	h := configured(t, b)
	for _, r := range []*http.Request{browserRequest("/"), selectionRequest(t, h, "knock.example.test", "text/html", "duration=2w"), selectionRequest(t, h, "knock.example.test", "application/json", "duration=1mo"), selectionRequest(t, h, "knock.example.test", "text/html", "action=renew")} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 503 || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "Access granted") {
			t.Fatalf("unexpected failure response: %d %s", w.Code, w.Body.String())
		}
	}
}

func TestInvalidRedirectConfiguration(t *testing.T) {
	for _, s := range []string{`null`, `[]`, `{}` + "{}", `{"A.test":"https://a.test","a.test":"https://b.test"}`, `{"*.test":"https://a.test"}`, `{"a.test":"//a.test"}`, `{"a.test":"http://a.test"}`, `{"a.test":null}`, `{"a.test":"https://u@a.test"}`, `{"a.test":"https://a.test:66535/"}`, `{"a.test":"https://a.test\\foo.test/"}`, `{"a.test":"https://a.test:/" }`, `{"a.test":"https://a.test\r\nheader: val"}`} {
		if _, err := redirectTargets(s); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}
func TestDurationMenuConfig(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, s := range []string{" ", "1d,", "1d,01d", "1m", "0mo", "-3d", "119999mo"} {
		if _, err := durationChoices(s, now); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
