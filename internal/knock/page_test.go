package knock

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"cilium-knock-controller/internal/grants"
)

func browserRequest(path string) *http.Request {
	req := httptest.NewRequest("GET", "https://knock.example.test"+path, nil)
	req.SetBasicAuth("user", testSecret)
	req.Header.Set("X-Forwarded-For", "2001:db8::1, 192.0.2.1")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	return req
}

func TestBrowserGrant(t *testing.T) {
	expiry := time.Date(2030, 1, 2, 3, 4, 5, 123, time.UTC)
	h := newTestHandler(t, &recordingBackend{expiry: expiry})
	req := selectionRequest(t, h, "unconfigured.test", "text/html", "action=grant")
	req.Header.Set("X-Forwarded-Host", "knock.other.test")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, wanted := range []string{`<img src="/logo.svg"`, "Access granted", "198.51.100.19", expiry.Format(time.RFC3339Nano), "2 Jan 2030, 03:04:05 UTC"} {
		if !strings.Contains(body, wanted) {
			t.Errorf("missing %q", wanted)
		}
	}
	if rec.Code != 200 || rec.Header().Get("Vary") != "Accept" || rec.Header().Get("Referrer-Policy") != "no-referrer" ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "img-src 'self';") || rec.Header().Get("Location") != "" {
		t.Fatalf("unexpected page or headers: %v", rec.Result())
	}
	if strings.Contains(body, "https://") || strings.Contains(body, req.Host) {
		t.Fatal("unexpected external link or host")
	}
}

func TestBrowserPending(t *testing.T) {
	rec := httptest.NewRecorder()
	newTestHandler(t, &recordingBackend{err: errors.New("pending")}).ServeHTTP(rec, browserRequest("/"))
	body := rec.Body.String()
	if rec.Code != 503 || !strings.Contains(body, "Try again") || strings.Contains(body, "Access granted") || strings.Contains(body, "Continue to") {
		t.Fatalf("unexpected pending page: %d %s", rec.Code, body)
	}
}

func TestLoadingPageAssetsDoesNotKnock(t *testing.T) {
	b := &recordingBackend{}
	h := newTestHandler(t, b)
	for path, contentType := range map[string]string{"/knock.css": "text/css; charset=utf-8", "/logo.svg": "image/svg+xml"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, browserRequest(path))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != contentType || rec.Body.Len() == 0 || b.granted.IsValid() || b.revoked.IsValid() {
			t.Fatalf("unexpected asset response or grant operation at %s", path)
		}
	}
}

func TestHTMLPreference(t *testing.T) {
	for _, tc := range []struct {
		accept string
		html   bool
	}{
		{"", false}, {"*/*", false}, {"application/json", false},
		{"text/html;q=0,*/*;q=1", false}, {"text/html;q=0.1,application/json", false},
		{"application/json;q=0.5,text/html", true}, {"text/html;q=bad", false},
	} {
		if got := prefersHTML([]string{tc.accept}); got != tc.html {
			t.Errorf("Accept %q: got HTML=%v", tc.accept, got)
		}
	}
}

func TestOpenRevocationPageWithoutChangingGrant(t *testing.T) {
	b := &recordingBackend{owned: grants.Entries{netip.MustParseAddr("192.0.2.77"): time.Now()}}
	h := newTestHandler(t, b)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, browserRequest("/revoke"))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, "Revoke access") || !strings.Contains(body, "192.0.2.77") || strings.Contains(body, "2001:db8::1") || b.owner != "user" || strings.Contains(body, "Access granted") || b.granted.IsValid() || b.revoked.IsValid() {
		t.Fatalf("unexpected revocation page or grant operation: %d", rec.Code)
	}
}

func TestRevocationPageLinksBackToKnock(t *testing.T) {
	for _, owned := range []grants.Entries{nil, {netip.MustParseAddr("192.0.2.77"): time.Now()}} {
		rec := httptest.NewRecorder()
		h := newTestHandler(t, &recordingBackend{owned: owned})
		h.ServeHTTP(rec, browserRequest("/revoke"))
		if !strings.Contains(rec.Body.String(), `href="/">Back to knock page</a>`) {
			t.Errorf("missing link back to knock page with %d grants", len(owned))
		}
	}
}

func TestDurationFormSubmitsOnlyToKnockOrigin(t *testing.T) {
	var choices []grants.Duration
	for _, value := range []string{"2w", "1d"} {
		duration, err := grants.ParseDuration(value)
		if err != nil {
			t.Fatal(err)
		}
		choices = append(choices, duration)
	}
	rec := httptest.NewRecorder()
	writePage(rec, http.StatusOK, formPage, "https://home.example.test/start?tab=apps",
		netip.MustParseAddr("2001:db8::1"), time.Time{}, choices...)
	body := rec.Body.String()
	first, second := strings.Index(body, `value="2w"`), strings.Index(body, `value="1d"`)
	if first < 0 || second <= first || strings.Count(body, "<option ") != len(choices) {
		t.Fatal("duration menu did not preserve configured choices in order")
	}
	if !strings.Contains(body, `<form method="post" action="/">`) || strings.Contains(body, "/knock.js") || strings.Contains(body, "tab=apps") {
		t.Fatal("expected a native same-origin form")
	}
	policy := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "form-action 'self' https:;") {
		t.Errorf("unexpected form-action policy: %s", policy)
	}
	for _, state := range []pageState{formPage, renewPage, revokePage} {
		rec := httptest.NewRecorder()
		renderPage(rec, http.StatusOK, pageData{State: state})
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "form-action 'self';") {
			t.Errorf("expected same-origin form policy for %s without a redirect", state)
		}
	}
}
