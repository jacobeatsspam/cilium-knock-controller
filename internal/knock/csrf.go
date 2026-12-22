package knock

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

const csrfCookie = "__Host-knock-csrf"
const csrfHeader = "X-CSRF-Token"

// The proxy supplies an identity but no session ID. Bind the form to a host-only
// browser nonce and the address displayed when the user opened the page.
func (h *handler) csrfToken(w http.ResponseWriter, r *http.Request, user string, ip netip.Addr) string {
	var nonce string
	if cookies := r.CookiesNamed(csrfCookie); len(cookies) == 1 {
		nonce = cookies[0].Value
	}
	if nonce == "" {
		if r.Method != http.MethodGet {
			return ""
		}
		nonce = rand.Text()
		http.SetCookie(w, &http.Cookie{
			Name: csrfCookie, Value: nonce, Path: "/", Secure: true,
			HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
	}
	mac := hmac.New(sha256.New, h.password[:])
	fmt.Fprintf(mac, "knock-csrf-v1 %q %q %q %q", nonce, normalizedHost(r.Host), ip.String(), user)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Browsers may omit Origin for a same-origin request. Accept their HTTPS
// Referer in that case, but never override a mismatching or opaque Origin.
func sameOrigin(r *http.Request) bool {
	values := r.Header.Values("Origin")
	fromOrigin := len(values) > 0
	if !fromOrigin {
		values = r.Header.Values("Referer")
	}
	if len(values) != 1 || strings.ContainsAny(values[0], "\\ \t\r\n") {
		return false
	}
	u, err := url.Parse(values[0])
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if fromOrigin && (u.Path != "" || u.RawQuery != "" || u.ForceQuery) {
		return false
	}
	return normalizedHost(u.Host) == normalizedHost(r.Host)
}

func writeParams(w http.ResponseWriter, r *http.Request, expected string) (url.Values, bool) {
	if !sameOrigin(r) {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return nil, false
	}
	var form url.Values
	if r.Method == http.MethodPost {
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || len(r.Header.Values("Content-Type")) != 1 || media != "application/x-www-form-urlencoded" {
			http.Error(w, "URL-encoded form required", http.StatusUnsupportedMediaType)
			return nil, false
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
		if err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return nil, false
		}
		form, err = url.ParseQuery(string(body))
		if err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return nil, false
		}
	}
	tokens := append(r.Header.Values(csrfHeader), form["csrf"]...)
	if expected == "" || len(tokens) != 1 || !hmac.Equal([]byte(tokens[0]), []byte(expected)) {
		http.Error(w, "invalid CSRF token, reload the page and try again", http.StatusForbidden)
		return nil, false
	}
	form.Del("csrf")
	if r.Method == http.MethodPost {
		if len(form) != 1 || len(form["duration"])+len(form["action"])+len(form["ip"]) != 1 {
			http.Error(w, "exactly one form value is required", http.StatusBadRequest)
			return nil, false
		}
	}
	return form, true
}
