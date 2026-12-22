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

type recordingBackend struct {
	owned                   grants.Entries
	selected                grants.Duration
	observed                netip.Addr
	renewals, reads, writes int
	owner                   string
	granted, revoked        netip.Addr
	expiry                  time.Time
	renewed                 bool
	err                     error
}

func (b *recordingBackend) Knock(_ context.Context, user string, ip netip.Addr) (time.Time, bool, error) {
	b.owner = user
	b.granted = ip
	return b.expiry, b.renewed, b.err
}

func (b *recordingBackend) Revoke(_ context.Context, user string, ip netip.Addr) error {
	b.owner = user
	b.revoked = ip
	return b.err
}

func (b *recordingBackend) List(_ context.Context, user string) (grants.Entries, error) {
	b.owner = user
	return b.owned, b.err
}

func addCSRF(t *testing.T, h http.Handler, req *http.Request) {
	t.Helper()
	get := httptest.NewRequest("GET", "/revoke", nil)
	get.Host = req.Host
	get.Header = req.Header.Clone()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, get)
	token := w.Header().Get(csrfHeader)
	if token == "" || len(w.Result().Cookies()) != 1 {
		t.Fatalf("missing CSRF credentials on GET, status %d", w.Code)
	}
	req.AddCookie(w.Result().Cookies()[0])
	req.Header.Set(csrfHeader, token)
}

const testSecret = "private-backend-password-for-test"

func testProxy() ProxyConfig {
	return ProxyConfig{Secret: testSecret, GatewayCIDRs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}}
}

func newTestHandler(t *testing.T, b *recordingBackend) http.Handler {
	t.Helper()
	h, err := NewHandler(b, testProxy(),
		`{"knock.example.test":"https://example.test/","knock.other.test":"https://other.test/"}`, "")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestGrantAndRevokeObservedAddress(t *testing.T) {
	b := &recordingBackend{expiry: time.Now().UTC().Add(336 * time.Hour)}
	h := newTestHandler(t, b)
	client := netip.MustParseAddr("2001:db8::17")
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		body := ""
		if method == "POST" {
			body = "action=grant"
		}
		req := httptest.NewRequest(method, "/", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://"+req.Host)
		req.SetBasicAuth("external-user", testSecret)
		req.Header.Set("X-Forwarded-User", "somebody-else")
		req.Header.Add("X-Forwarded-For", "198.51.100.99")
		req.Header.Add("X-Forwarded-For", client.String()+", 192.0.2.1")
		addCSRF(t, h, req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if b.owner != "external-user" {
			t.Fatalf("unexpected grant owner %q", b.owner)
		}
		if method == http.MethodPost {
			var data struct {
				IP        netip.Addr `json:"ip"`
				ExpiresAt time.Time  `json:"expiresAt"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
				t.Fatal(err)
			}
			if rec.Code != 201 || b.granted != client || data.IP != client || !data.ExpiresAt.Equal(b.expiry) {
				t.Fatalf("unexpected grant response %d %+v", rec.Code, data)
			}
		} else if rec.Code != 204 || b.revoked != client {
			t.Fatalf("revoke returned %d for %v", rec.Code, b.revoked)
		}
	}
}

func TestRejectUntrustedRequest(t *testing.T) {
	const valid = "198.51.100.2, 192.0.2.1"
	for _, tc := range []struct {
		name, password, chain, target, method string
		want                                  int
	}{
		{"anonymous", "", valid, "/", "GET", 401},
		{"invalid password", "wrong", valid, "/", "GET", 401},
		{"missing client", testSecret, "192.0.2.1", "/", "GET", 403},
		{"non-gateway peer", testSecret, "198.51.100.2, 192.0.2.9", "/", "GET", 403},
		{"proxy as client", testSecret, "198.51.100.2, 192.0.2.1, 192.0.2.1", "/", "GET", 403},
		{"range", testSecret, "198.51.100.0/24, 192.0.2.1", "/", "GET", 403},
		{"malformed", testSecret, "198.51.100.2,,192.0.2.1", "/", "GET", 403},
		{"scoped", testSecret, "::ffff:198.51.100.2%eth0, 192.0.2.1", "/", "GET", 403},
		{"client override", testSecret, valid, "/?ip=192.0.2.8", "GET", 400},
		{"revoke override", testSecret, valid, "/?ip=192.0.2.8", "DELETE", 400},
		{"wrong path", testSecret, valid, "/favicon.ico", "GET", 404},
		{"wrong method", testSecret, valid, "/", "HEAD", 405},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &recordingBackend{}
			req := httptest.NewRequest(tc.method, tc.target, nil)
			req.Header.Set("X-Forwarded-For", tc.chain)
			req.Header.Set("X-Forwarded-User", "claimed")
			if tc.password != "" {
				req.SetBasicAuth("external-user", tc.password)
			}
			rec := httptest.NewRecorder()
			newTestHandler(t, b).ServeHTTP(rec, req)
			if rec.Code != tc.want || b.granted.IsValid() || b.revoked.IsValid() {
				t.Fatalf("status %d, grant %v, revoke %v", rec.Code, b.granted, b.revoked)
			}
		})
	}
}

func TestBackendFailure(t *testing.T) {
	b := &recordingBackend{err: errors.New("publication failed")}
	h := newTestHandler(t, b)
	for _, method := range []string{"GET", "DELETE"} {
		req := httptest.NewRequest(method, "/", nil)
		req.SetBasicAuth("external-user", testSecret)
		req.Header.Set("X-Forwarded-For", "::ffff:198.51.100.2, 192.0.2.1")
		if method == "DELETE" {
			req.Header.Set("Origin", "https://"+req.Host)
			addCSRF(t, h, req)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 503 || strings.Contains(rec.Body.String(), "expiresAt") {
			t.Fatalf("reported success before publication: %d %s", rec.Code, rec.Body)
		}
	}
}

func TestGatewayTrustRequiresIndividualAddresses(t *testing.T) {
	for _, network := range []string{"192.0.2.0/24", "2001:db8::/64", "0.0.0.0/0", "ff02::1/128"} {
		proxy := ProxyConfig{Secret: testSecret, GatewayCIDRs: []netip.Prefix{netip.MustParsePrefix(network)}}
		if _, err := NewHandler(&recordingBackend{}, proxy, "", ""); err == nil {
			t.Errorf("accepted gateway network %s", network)
		}
	}
}

func TestInvalidForwardingMode(t *testing.T) {
	for _, mode := range []string{"auto", "client-only"} {
		proxy := testProxy()
		proxy.XFFMode = mode
		if _, err := NewHandler(&recordingBackend{}, proxy, "", ""); err == nil {
			t.Fatalf("accepted mode %q with a gateway allowlist", mode)
		}
	}
}

func TestKnockWithoutGatewayAllowlist(t *testing.T) {
	for _, tc := range []struct {
		name, mode, password string
		values               []string
		status               int
		wantIP               string
	}{
		{"dynamic gateway", "", testSecret, []string{"198.51.100.99, 198.51.100.2, 10.0.0.11"}, 200, "198.51.100.2"},
		{"wrong credential", "", "wrong", []string{"198.51.100.2, 10.0.0.11"}, 401, ""},
		{"missing hop", "", testSecret, []string{"198.51.100.2"}, 403, ""},
		{"invalid gateway", "", testSecret, []string{"198.51.100.2, invalid"}, 403, ""},
		{"invalid client", "", testSecret, []string{"invalid, 10.0.0.11"}, 403, ""},
		{"explicit append", "append", testSecret, []string{"198.51.100.2, 10.0.0.11"}, 200, "198.51.100.2"},
		{"single client", "client-only", testSecret, []string{"198.51.100.2"}, 200, "198.51.100.2"},
		{"outpost repeats client", "client-only", testSecret, []string{"2001:db8::17, 2001:db8::17"}, 200, "2001:db8::17"},
		{"spoofed prefix", "client-only", testSecret, []string{"198.51.100.71, 198.51.100.2"}, 403, ""},
		{"outpost repeats prefix", "client-only", testSecret, []string{"198.51.100.71, 198.51.100.2, 198.51.100.71"}, 403, ""},
		{"multiple headers", "client-only", testSecret, []string{"198.51.100.71", "2001:db8::17"}, 403, ""},
		{"empty first", "client-only", testSecret, []string{", 198.51.100.2"}, 403, ""},
		{"wrong outpost credential", "client-only", "wrong", []string{"198.51.100.2"}, 401, ""},
		{"missing", "client-only", testSecret, nil, 403, ""},
		{"empty last", "client-only", testSecret, []string{"198.51.100.2, "}, 403, ""},
		{"invalid last", "client-only", testSecret, []string{"198.51.100.2, invalid"}, 403, ""},
		{"scoped", "client-only", testSecret, []string{"2001:db8::17%eth0"}, 403, ""},
		{"loopback", "client-only", testSecret, []string{"::ffff:127.0.0.1"}, 403, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &recordingBackend{}
			h, err := NewHandler(b, ProxyConfig{Secret: testSecret, XFFMode: tc.mode}, "", "")
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.SetBasicAuth("external-user", tc.password)
			for _, v := range tc.values {
				req.Header.Add("X-Forwarded-For", v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			var want netip.Addr
			wantReads := 0
			if tc.wantIP != "" {
				want = netip.MustParseAddr(tc.wantIP)
				wantReads = 1
			}
			if rec.Code != tc.status || b.observed != want || b.reads != wantReads || b.writes != 0 || b.granted.IsValid() {
				t.Fatalf("status %d, observed %v, reads %d, writes %d", rec.Code, b.observed, b.reads, b.writes)
			}
		})
	}
}

func TestRedirectOnlyAfterConfirmedPostOnExactHost(t *testing.T) {
	for _, tc := range []struct {
		host, target string
	}{
		{"knock.example.test", "https://example.test/"},
		{"knock.other.test", "https://other.test/"},
		{"KNOCK.EXAMPLE.TEST:443", "https://example.test/"},
		{"knock.example.test:8080", ""},
		{"unknown.test", ""},
		{"knock.example.test.somewhere.test", ""},
	} {
		for _, action := range []string{"grant", "renew"} {
			b := &recordingBackend{renewed: action == "renew", expiry: time.Now().UTC()}
			h := newTestHandler(t, b)
			req := selectionRequest(t, h, tc.host, "text/html", "action="+action)
			req.Header.Set("X-Forwarded-Host", "knock.other.test")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			want := http.StatusOK
			if tc.target != "" {
				want = http.StatusFound
			}
			if rec.Code != want || rec.Header().Get("Location") != tc.target || rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s %s: HTTP %d, Location %q", tc.host, action, rec.Code, rec.Header().Get("Location"))
			}
		}
	}
}

func TestRenewalCannotRecreateExpiredGrant(t *testing.T) {
	b := &recordingBackend{}
	for _, h := range []http.Handler{newTestHandler(t, b), configured(t, b)} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, selectionRequest(t, h, "knock.example.test", "text/html", "action=renew"))
		if w.Code != 409 || b.granted.IsValid() || b.writes != 0 || w.Header().Get("Location") != "" {
			t.Fatalf("stale renewal: HTTP %d, backend %+v", w.Code, b)
		}
	}
}
