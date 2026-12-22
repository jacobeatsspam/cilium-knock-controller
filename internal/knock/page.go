package knock

import (
	_ "embed"
	"html/template"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"cilium-knock-controller/internal/grants"
)

//go:embed page.html
var pageMarkup string

//go:embed knock.css
var pageCSS []byte

//go:embed logo.svg
var pageLogo []byte

var grantPage = template.Must(template.New("grant").Parse(pageMarkup))

var pageAssets = map[string]struct {
	contentType string
	body        []byte
}{
	"/knock.css": {"text/css; charset=utf-8", pageCSS},
	"/logo.svg":  {"image/svg+xml", pageLogo},
}

// Require an explicit HTML preference. Generic API clients retain their JSON response.
func prefersHTML(values []string) bool {
	var html, json float64
	for _, entry := range strings.Split(strings.Join(values, ","), ",") {
		media, params, err := mime.ParseMediaType(strings.TrimSpace(entry))
		if err != nil {
			continue
		}
		q := 1.0
		if value, ok := params["q"]; ok {
			q, err = strconv.ParseFloat(value, 64)
			if err != nil || !(q >= 0 && q <= 1) {
				continue
			}
		}
		switch media {
		case "text/html":
			html = max(html, q)
		case "application/json":
			json = max(json, q)
		}
	}
	return html > 0 && html >= json
}

type pageState string

const (
	formPage    pageState = "form"
	renewPage   pageState = "renew"
	grantedPage pageState = "granted"
	pendingPage pageState = "pending"
	revokePage  pageState = "revoke"
)

type pageData struct {
	State               pageState
	CSRF                string
	Durations           []grants.Duration
	Grants              map[string]time.Time
	Domain, IP, At, UTC string
}

func writePage(w http.ResponseWriter, status int, state pageState, target string, ip netip.Addr, expiry time.Time, durations ...grants.Duration) {
	destination, _ := url.Parse(target) // Validated at startup.
	renderPage(w, status, pageData{
		State: state, Domain: destination.Host, Durations: durations, IP: ip.String(),
		At: expiry.UTC().Format(time.RFC3339Nano), UTC: expiry.UTC().Format("2 Jan 2006, 15:04:05 UTC"),
	})
}

func renderPage(w http.ResponseWriter, status int, page pageData) {
	formAction := "'none'"
	referrerPolicy := "no-referrer"
	if page.State == formPage || page.State == renewPage || page.State == revokePage {
		page.CSRF = w.Header().Get(csrfHeader)
		formAction = "'self'"
		if page.Domain != "" {
			// Chromium checks every redirect, including the app's HTTPS sign-in provider.
			formAction = "'self' https:"
		}
		referrerPolicy = "same-origin"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action "+formAction+"; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", referrerPolicy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = grantPage.Execute(w, page)
}
