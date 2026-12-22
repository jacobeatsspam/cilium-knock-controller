package browser

import (
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"time"

	pw "github.com/mxschmitt/playwright-go"
)

func (s session) grant(ip, stamp string, start time.Time, days int) {
	s.Helper()
	expiry, err := time.Parse(time.RFC3339Nano, stamp)
	s.check(err)
	_, offset := expiry.Zone()
	lifetime := time.Duration(days) * 24 * time.Hour
	s.want(ip == s.ip && offset == 0 && !expiry.Before(start.Add(lifetime-5*time.Second)) && !expiry.After(time.Now().Add(lifetime+5*time.Second)), "unexpected grant address, expiry, or timezone")
}

func (s session) api(method, form, origin string, status int, jsonBody bool) map[string]any {
	s.Helper()
	req, err := http.NewRequest(method, s.origin, strings.NewReader(form))
	s.check(err)
	if method == "POST" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if jsonBody {
		req.Header.Set("Accept", "application/json")
	}
	cookies, err := s.Context().Cookies(s.origin)
	s.check(err)
	for _, c := range cookies {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if method != "GET" {
		read, err := http.NewRequest("GET", s.origin, nil)
		s.check(err)
		read.Header.Set("Cookie", req.Header.Get("Cookie"))
		read.Header.Set("Accept", "application/json")
		resp, err := client.Do(read)
		s.check(err)
		resp.Body.Close()
		token := resp.Header.Get("X-CSRF-Token")
		s.want(resp.StatusCode == 200 && token != "", "missing CSRF token")
		req.Header.Set("X-CSRF-Token", token)
	}
	resp, err := client.Do(req)
	s.check(err)
	defer resp.Body.Close()
	if resp.StatusCode != status {
		s.Fatalf("%s knock returned HTTP %d, want %d", method, resp.StatusCode, status)
	}
	if !jsonBody {
		return nil
	}
	s.want(strings.Split(resp.Header.Get("Content-Type"), ";")[0] == "application/json", "expected JSON")
	var data map[string]any
	s.check(json.NewDecoder(resp.Body).Decode(&data))
	return data
}

func (s session) revoke() {
	path := s.origin + "revoke"
	s.want(s.visit(path).Status() == 200, "could not open revocation page")
	s.visible(s.role("heading", "Revoke access"))
	picker := s.label("IP address and expiry")
	count, err := picker.Locator("option").Count()
	s.check(err)
	s.want(count == 1, "expected one revocable grant")
	_, err = picker.SelectOption(pw.SelectOptionValues{Values: pw.StringSlice(s.ip)})
	s.check(err)
	r := s.response(path, "POST", func() error { return s.role("button", "Revoke selected grant").Click() })
	s.want(r.Status() == 303, "unexpected revocation status")
	empty := s.GetByText("You have no active grants to revoke.")
	s.visible(empty)

	start := time.Now()
	days := 14
	form := "action=grant"
	configured := os.Getenv("E2E_FLOW") == "form"
	origin := strings.TrimSuffix(s.origin, "/")
	status := s.api("GET", "", "", 200, true)
	s.want(len(status) == 2 && status["active"] == false && status["ip"] == s.ip, "incorrect inactive status")
	if configured {
		form, days = "duration=2d", 2
	}
	grant := s.api("POST", form, origin, 201, true)
	ip, _ := grant["ip"].(string)
	stamp, _ := grant["expiresAt"].(string)
	s.grant(ip, stamp, start, days)
	if configured {
		repeat := s.api("POST", "duration=1d", origin, 200, true)
		s.want(reflect.DeepEqual(repeat, grant), "repeat POST changed the grant")
	}
	status = s.api("GET", "", "", 200, true)
	s.want(len(status) == 3 && status["active"] == true && status["ip"] == ip && status["expiresAt"] == stamp, "status GET changed the grant")
	renewed := s.api("POST", "action=renew", origin, 200, true)
	after, _ := renewed["expiresAt"].(string)
	expiry, err := time.Parse(time.RFC3339Nano, after)
	s.check(err)
	before, err := time.Parse(time.RFC3339Nano, stamp)
	s.check(err)
	s.want(renewed["ip"] == ip && expiry.After(before), "explicit API renewal did not extend expiry")
	s.api("DELETE", "", origin, 204, false)
	s.want(s.visit(path).Status() == 200, "could not reload revocation page")
	s.visible(empty)
}
