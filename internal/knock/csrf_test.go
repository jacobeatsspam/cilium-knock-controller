package knock

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFFormAndCookie(t *testing.T) {
	b := &recordingBackend{}
	h := configured(t, b)
	get := browserRequest("/")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, get)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one session cookie, got %d", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Name != "__Host-knock-csrf" || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure ||
		cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("missing CSRF cookie protection")
	}
	token := w.Header().Get(csrfHeader)
	if token == "" || token == cookie.Value || !strings.Contains(w.Body.String(), `name="csrf" value="`+token+`"`) {
		t.Fatal("expected a signed form token")
	}
	get.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, get)
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get(csrfHeader) != token {
		t.Fatal("second tab invalidated the first form")
	}
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/", "duration=1d&csrf=" + token, 201},
		{"/", "duration=1d&csrf=" + token + "&csrf=" + token, 403},
		{"/revoke", "ip=192.0.2.8&csrf=" + token, 303},
	} {
		r := httptest.NewRequest("POST", "https://"+get.Host+tc.path, strings.NewReader(tc.body))
		r.Header = get.Header.Clone()
		r.Header.Set("Origin", "https://"+get.Host)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Accept", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || w.Header().Get(csrfHeader) != "" {
			t.Fatalf("POST %s returned %d, want %d", tc.path, w.Code, tc.want)
		}
	}
	if b.writes != 1 || b.revoked.String() != "192.0.2.8" {
		t.Fatal("unexpected form writes")
	}
}

func TestCSRFRejectsInvalidWrites(t *testing.T) {
	for _, tc := range []struct {
		name   string
		modify func(*http.Request)
	}{
		{"missing token", func(r *http.Request) { r.Header.Del(csrfHeader) }},
		{"wrong token", func(r *http.Request) { r.Header.Set(csrfHeader, "invalid") }},
		{"duplicate header", func(r *http.Request) { r.Header.Add(csrfHeader, r.Header.Get(csrfHeader)) }},
		{"missing cookie", func(r *http.Request) { r.Header.Del("Cookie") }},
		{"different cookie", func(r *http.Request) { r.Header.Set("Cookie", csrfCookie+"=other") }},
		{"duplicate cookie", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: csrfCookie, Value: "other"}) }},
		{"different user", func(r *http.Request) { r.SetBasicAuth("bob", testSecret) }},
		{"different network", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.8, 192.0.2.1") }},
		{"different host", func(r *http.Request) { r.Host = "knock.other.test"; r.Header.Set("Origin", "https://"+r.Host) }},
		{"untrusted origin", func(r *http.Request) { r.Header.Set("Origin", "https://other.test") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &recordingBackend{renewed: true}
			h := newTestHandler(t, b)
			for _, submit := range []struct{ method, path, form string }{
				{"POST", "/", "action=grant"},
				{"POST", "/", "action=renew"},
				{"POST", "/revoke", "ip=192.0.2.8"},
				{"DELETE", "/", ""},
			} {
				req := selectionRequest(t, h, "knock.example.test", "application/json", submit.form)
				req.Method, req.URL.Path = submit.method, submit.path
				tc.modify(req)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != 403 || b.granted.IsValid() || b.revoked.IsValid() || b.renewals != 0 {
					t.Fatalf("%s %s returned %d or changed a grant", submit.method, submit.path, w.Code)
				}
			}
		})
	}
}

func TestRejectHeaderAndFormTokenTogether(t *testing.T) {
	b := &recordingBackend{}
	h := configured(t, b)
	r := selectionRequest(t, h, "knock.example.test", "application/json", "duration=1d&csrf=other")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 || b.writes != 0 {
		t.Fatalf("ambiguous CSRF token returned %d", w.Code)
	}
}
