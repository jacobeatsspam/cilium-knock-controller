package browser

import (
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pw "github.com/mxschmitt/playwright-go"
)

const cookieFile = "/tmp/knock-cookies"

type session struct {
	*testing.T
	pw.Page
	origin, provider, ip, target string
}

// Browser errors may contain cookies or a callback URL with a single-use code.
func (s session) check(err error) {
	s.Helper()
	if err != nil {
		s.Fatalf("browser operation failed (%T), current host %s", err, hostname(s.URL()))
	}
}

func hostname(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func (s session) want(ok bool, message string) {
	s.Helper()
	if !ok {
		s.Fatal(message)
	}
}

func (s session) role(role pw.AriaRole, name string) pw.Locator {
	return s.GetByRole(role, pw.PageGetByRoleOptions{Name: name, Exact: pw.Bool(true)})
}

func (s session) label(name string) pw.Locator {
	return s.GetByLabel(name, pw.PageGetByLabelOptions{Exact: pw.Bool(true)})
}

func (s session) visible(loc pw.Locator) {
	s.Helper()
	s.check(pw.NewPlaywrightAssertions(60000).Locator(loc).ToBeVisible())
}

func (s session) visit(raw string) pw.Response {
	s.Helper()
	r, err := s.Goto(raw, pw.PageGotoOptions{WaitUntil: pw.WaitUntilStateDomcontentloaded})
	s.check(err)
	return r
}

func (s session) response(raw, method string, action func() error) pw.Response {
	s.Helper()
	r, err := s.ExpectResponse(func(r pw.Response) bool {
		return strings.SplitN(r.URL(), "?", 2)[0] == raw && r.Request().IsNavigationRequest() && r.Request().Method() == method
	}, action, pw.PageExpectResponseOptions{Timeout: pw.Float(60000)})
	s.check(err)
	return r
}

func (s session) login(user string) error {
	idp := "https://idp-" + s.provider + ".test/"
	password := os.Getenv("E2E_USER_PASSWORD")
	s.want(strings.HasPrefix(s.URL(), idp) && password != "", "unexpected identity provider or missing password")
	if s.provider == "authentik" {
		identification := s.Locator("ak-stage-identification")
		s.check(identification.Locator("input[name=uidField]").Fill(user))
		s.check(identification.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Log in"}).Click())
		stage := s.Locator("ak-stage-password")
		s.want(strings.HasPrefix(s.URL(), idp), "unexpected password destination")
		s.check(stage.Locator("input[name=password]").Fill(password))
		return stage.GetByRole("button", pw.LocatorGetByRoleOptions{Name: "Continue"}).Click()
	}
	s.check(s.label("Username").Fill(user))
	s.check(s.role("button", "Begin").Click())
	s.want(strings.HasPrefix(s.URL(), idp), "unexpected password destination")
	s.check(s.label("Password").Fill(password))
	s.check(s.role("button", "Submit").Click())
	_, err := s.WaitForFunction(`location.hostname !== 'idp-kanidm.test' || document.querySelector('form[action="/ui/oauth2/consent"]') !== null`, nil)
	s.check(err)
	if strings.HasPrefix(s.URL(), idp) {
		return s.role("button", "Proceed").Click()
	}
	return nil
}

func (s session) appSignIn() {
	s.visible(s.label("Username"))
	s.want(hostname(s.URL()) == "idp-kanidm.test", "expected the protected app's separate Kanidm sign-in")
}

func (s session) confirmation(start time.Time, days int) {
	s.visible(s.role("heading", "Access granted"))
	ip, err := s.Locator("dd code").InnerText()
	s.check(err)
	expiry := s.Locator("dd time")
	display, err := expiry.InnerText()
	s.check(err)
	s.want(strings.HasSuffix(display, " UTC"), "grant expiry must display UTC")
	stamp, err := expiry.GetAttribute("datetime")
	s.check(err)
	s.grant(ip, stamp, start, days)
}

func (s session) durationForm() {
	picker := s.label("Allow access for")
	s.visible(picker)
	name, err := picker.GetAttribute("name")
	s.check(err)
	values, err := picker.Locator("option").EvaluateAll("options => options.map(o => o.value).join(',')")
	s.check(err)
	s.want(name == "duration" && values == "1d,2d,3d,1w,2w,1mo,6mo", "unexpected duration options")
	fits, err := s.Evaluate("document.documentElement.scrollWidth <= innerWidth")
	s.check(err)
	s.want(fits == true, "duration form overflows the mobile viewport")
	for _, tc := range []struct {
		duration, origin string
		status           int
	}{
		{"5d", strings.TrimSuffix(s.origin, "/"), 400}, {"2d", "https://idp-" + s.provider + ".test", 403},
	} {
		s.api("POST", "duration="+tc.duration, tc.origin, tc.status, false)
		s.want(s.visit(s.origin).Status() == 200, "could not revisit duration picker")
		s.visible(picker)
	}
	_, err = picker.SelectOption(pw.SelectOptionValues{Values: pw.StringSlice("3d")})
	s.check(err)
}

func (s session) submit(button, field, value string, days int) {
	start := time.Now()
	var posted pw.Response
	submit := func() error {
		posted = s.response(s.origin, "POST", func() error { return s.role("button", button).Click() })
		return nil
	}
	if s.target != "" {
		var navigations atomic.Int32
		s.OnResponse(func(r pw.Response) {
			if r.URL() == s.target && r.Request().IsNavigationRequest() {
				navigations.Add(1)
			}
		})
		s.response(s.target, "GET", submit)
		s.want(posted.Status() == 302 && posted.Headers()["location"] == s.target, "expected a redirect to the configured app")
		s.appSignIn()
		s.want(navigations.Load() == 1, "expected one navigation to the protected app")
	} else {
		s.check(submit())
		s.want(posted.Status() == 200 && posted.Headers()["location"] == "", "expected a local confirmation")
		s.want(s.URL() == s.origin, "unexpected form destination")
		s.confirmation(start, days)
		links, err := s.Locator("a[href^='https://']").Count()
		s.check(err)
		s.want(links == 0, "unexpected external link")
	}
	req := posted.Request()
	body, err := req.PostData()
	s.check(err)
	headers, err := req.AllHeaders()
	s.check(err)
	form, err := url.ParseQuery(body)
	s.check(err)
	s.want(len(form) == 2 && form.Get(field) == value && form.Get("csrf") != "" && strings.Split(headers["content-type"], ";")[0] == "application/x-www-form-urlencoded" && headers["origin"] == strings.TrimSuffix(s.origin, "/"), "incorrect browser form submission")
}

func TestKnock(t *testing.T) {
	mode := os.Getenv("E2E_BROWSER_MODE")
	if mode == "" {
		t.Skip("requires the provider browser fixture")
	}
	driver, err := pw.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = driver.Stop() })
	browser, err := driver.Chromium.Launch(pw.BrowserTypeLaunchOptions{ExecutablePath: pw.String("/usr/bin/chromium")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = browser.Close() })
	opts := pw.BrowserNewContextOptions{ExtraHttpHeaders: map[string]string{"X-Forwarded-For": "198.51.100.71"}}
	if mode == "form" {
		opts.Viewport = &pw.Size{Width: 375, Height: 667}
	}
	ctx, err := browser.NewContext(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctx.Close() })
	page, err := ctx.NewPage()
	if err != nil {
		t.Fatal(err)
	}
	page.SetDefaultTimeout(30000)
	provider := os.Getenv("E2E_PROVIDER")
	s := session{t, page, "https://knock-" + provider + ".test/", provider, os.Getenv("E2E_CLIENT_IP"), ""}
	callbackPath := "oauth2/callback"
	outpost := os.Getenv("E2E_FLOW") == "outpost"
	if outpost {
		callbackPath = "outpost.goauthentik.io/callback"
	}
	if provider == "authentik" {
		s.target = os.Getenv("E2E_FORM_TARGET")
	}
	if mode == "return" || mode == "revoke" {
		data, err := os.ReadFile(cookieFile)
		s.check(err)
		var cookies []pw.OptionalCookie
		s.check(json.Unmarshal(data, &cookies))
		s.check(ctx.AddCookies(cookies))
	}
	switch mode {
	case "return":
		s.want(s.visit(s.origin).Status() == 200, "expected renewal form")
		s.visible(s.role("heading", "Renew access"))
		days := 14
		if os.Getenv("E2E_FLOW") == "form" {
			days = 3
		}
		button := "Renew access"
		if s.target != "" {
			button = "Renew and continue"
		}
		s.submit(button, "action", "renew", days)
	case "revoke":
		s.check(os.Remove(cookieFile))
		s.revoke()
	case "denied":
		s.visit(s.origin)
		if outpost {
			s.check(s.login("knock-denied"))
			s.visible(s.GetByText("Permission denied", pw.PageGetByTextOptions{Exact: pw.Bool(true)}))
			return
		}
		r := s.response(s.origin+"oauth2/callback", "GET", func() error { return s.login("knock-denied") })
		u, err := url.Parse(r.URL())
		s.check(err)
		s.want(u.Query().Get("code") != "" && r.Status() == 403, "expected proxy denial after successful provider authentication")
	case "initial", "form":
		s.visit(s.origin)
		r := s.response(s.origin, "GET", func() error {
			callback := s.response(s.origin+callbackPath, "GET", func() error { return s.login("knock-user") })
			s.want(callback.Status() == 302 || callback.Status() == 303, "unexpected OIDC callback status")
			return nil
		})
		s.check(s.WaitForURL(s.origin))
		if r.Status() != 200 {
			t.Fatalf("GET after sign-in returned HTTP %d, want 200", r.Status())
		}
		s.want(strings.Split(r.Headers()["content-type"], ";")[0] == "text/html", "expected HTML after sign-in")
		s.visible(s.role("heading", "Request access"))
		href, err := s.role("link", "Manage my grants").GetAttribute("href")
		s.check(err)
		s.want(href == "/revoke", "missing grant management link")
		if mode == "form" {
			s.durationForm()
			s.submit("Grant access", "duration", "3d", 3)
		} else {
			s.submit("Grant access", "action", "grant", 14)
		}
		// Persist only knock cookies. The next browser must sign in to the app independently.
		cookies, err := ctx.Cookies(s.origin)
		s.check(err)
		data, err := json.Marshal(cookies)
		s.check(err)
		s.check(os.WriteFile(cookieFile, data, 0600))
	default:
		t.Fatalf("unknown browser mode %q", mode)
	}
}
