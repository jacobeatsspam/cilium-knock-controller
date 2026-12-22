// Package knock serves authenticated requests from a trusted authorization proxy.
package knock

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"cilium-knock-controller/internal/grants"
)

type Backend interface {
	List(context.Context, string) (grants.Entries, error)
	Knock(context.Context, string, netip.Addr) (time.Time, bool, error)
	Revoke(context.Context, string, netip.Addr) error
	Status(context.Context, string, netip.Addr) (time.Time, bool, error)
	RenewKnock(context.Context, string, netip.Addr) (time.Time, bool, error)
	SelectDuration(context.Context, string, netip.Addr, grants.Duration) (time.Time, bool, error)
}

type handler struct {
	durations  []grants.Duration
	backend    Backend
	password   [sha256.Size]byte
	gateways   map[netip.Addr]bool
	clientOnly bool
	redirects  map[string]string
}

type ProxyConfig struct {
	Secret       string
	GatewayCIDRs []netip.Prefix
	XFFMode      string
}

// NewHandler accepts requests forwarded by gateway -> authorization proxy.
// The proxy replaces Basic credentials with a session identity and a private password.
// By default both hops append their peer. In client-only mode the gateway replaces XFF.
// redirectURLs maps exact hosts to HTTPS destinations. durations is an ordered CSV menu.
func NewHandler(backend Backend, proxy ProxyConfig, redirectURLs, durations string) (http.Handler, error) {
	if backend == nil || len(proxy.Secret) < 32 {
		return nil, errors.New("knock requires a backend and a proxy secret of at least 32 bytes")
	}
	switch proxy.XFFMode {
	case "", "append":
	case "client-only":
		if len(proxy.GatewayCIDRs) != 0 {
			return nil, errors.New("KNOCK_XFF_MODE=client-only cannot verify KNOCK_TRUSTED_GATEWAY_IPS")
		}
	default:
		return nil, errors.New("KNOCK_XFF_MODE must be append or client-only")
	}
	gateways := make(map[netip.Addr]bool, len(proxy.GatewayCIDRs))
	for _, prefix := range proxy.GatewayCIDRs {
		ip := prefix.Addr()
		if !prefix.IsValid() || prefix.Bits() != ip.BitLen() || !ip.Unmap().IsGlobalUnicast() {
			return nil, errors.New("each trusted gateway must be a unicast /32 or /128 address")
		}
		gateways[ip.Unmap()] = true
	}
	redirects, err := redirectTargets(redirectURLs)
	if err != nil {
		return nil, err
	}
	choices, err := durationChoices(durations, time.Now())
	if err != nil {
		return nil, err
	}
	return &handler{
		backend: backend, password: sha256.Sum256([]byte(proxy.Secret)),
		gateways: gateways, clientOnly: proxy.XFFMode == "client-only",
		redirects: redirects, durations: choices,
	}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	asset, isAsset := pageAssets[r.URL.Path]
	if r.URL.Path != "/" && r.URL.Path != "/revoke" && !isAsset {
		http.NotFound(w, r)
		return
	}
	allowed := []string{http.MethodGet}
	if r.URL.Path == "/" {
		allowed = append(allowed, http.MethodPost, http.MethodDelete)
	} else if r.URL.Path == "/revoke" {
		allowed = append(allowed, http.MethodPost)
	}
	if !slices.Contains(allowed, r.Method) {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	user, password, ok := r.BasicAuth()
	digest := sha256.Sum256([]byte(password))
	if !ok || len(r.Header.Values("Authorization")) != 1 || !grants.ValidOwner(user) ||
		subtle.ConstantTimeCompare(digest[:], h.password[:]) != 1 {
		http.Error(w, "authorized proxy required", http.StatusUnauthorized)
		return
	}
	ip, ok := h.clientAddress(r.Header.Values("X-Forwarded-For"))
	if !ok {
		http.Error(w, "untrusted client address", http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || (r.Method != http.MethodPost && r.ContentLength != 0) {
		http.Error(w, "the endpoint accepts no parameters", http.StatusBadRequest)
		return
	}
	if isAsset {
		w.Header().Set("Content-Type", asset.contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(asset.body)
		return
	}
	token := h.csrfToken(w, r, user, ip)
	var form url.Values
	if r.Method == http.MethodGet {
		w.Header().Set(csrfHeader, token)
	} else {
		form, ok = writeParams(w, r, token)
		if !ok {
			return
		}
	}
	if r.URL.Path == "/revoke" {
		h.manageGrants(w, r, user, form)
		return
	}
	if r.Method == http.MethodDelete {
		if h.revoke(w, r, user, ip) {
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}
	w.Header().Add("Vary", "Accept")
	target := h.redirects[normalizedHost(r.Host)]
	browser := prefersHTML(r.Header.Values("Accept"))
	if r.Method == http.MethodGet {
		h.status(w, r, user, target, ip, browser)
		return
	}
	h.submit(w, r, user, target, ip, browser, form)
}

func (h *handler) revoke(w http.ResponseWriter, r *http.Request, user string, ip netip.Addr) bool {
	err := h.backend.Revoke(r.Context(), user, ip)
	if errors.Is(err, grants.ErrPermanent) {
		http.Error(w, "address is permanently allowed", http.StatusForbidden)
		return false
	}
	if err != nil {
		http.Error(w, "grant update unavailable", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func (h *handler) manageGrants(w http.ResponseWriter, r *http.Request, user string, form url.Values) {
	if r.Method == http.MethodPost {
		ip, err := netip.ParseAddr(form.Get("ip"))
		if err != nil || ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() {
			http.Error(w, "invalid grant address", http.StatusBadRequest)
			return
		}
		if h.revoke(w, r, user, ip.Unmap()) {
			http.Redirect(w, r, "/revoke", http.StatusSeeOther)
		}
		return
	}
	owned, err := h.backend.List(r.Context(), user)
	if err != nil {
		http.Error(w, "grant list unavailable", http.StatusServiceUnavailable)
		return
	}
	view := pageData{State: revokePage, Grants: make(map[string]time.Time, len(owned))}
	for ip, expiry := range owned {
		view.Grants[ip.String()] = expiry.UTC()
	}
	renderPage(w, http.StatusOK, view)
}

func writeUnavailable(w http.ResponseWriter, target string, ip netip.Addr, browser bool) {
	if browser {
		writePage(w, http.StatusServiceUnavailable, pendingPage, target, ip, time.Time{})
	} else {
		http.Error(w, "grant update unavailable", http.StatusServiceUnavailable)
	}
}

func writeGrant(w http.ResponseWriter, status int, ip netip.Addr, expiry time.Time) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		IP        netip.Addr `json:"ip"`
		ExpiresAt time.Time  `json:"expiresAt"`
	}{ip, expiry.UTC()})
}

func forwardedIP(value string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

func (h *handler) clientAddress(values []string) (netip.Addr, bool) {
	chain := strings.Join(values, ",")
	if h.clientOnly {
		// The gateway overwrites XFF. Some Authentik versions repeat that IP.
		// A different second IP or a longer chain is ambiguous. Fail closed.
		first, second, repeated := strings.Cut(chain, ",")
		client, ok := forwardedIP(first)
		if !ok || !repeated {
			return client, ok
		}
		other, ok := forwardedIP(second)
		return client, ok && client == other
	}

	// Only the last two entries were appended by trusted hops.
	rest, last, found := strings.CutLast(chain, ",")
	gateway, ok := forwardedIP(last)
	if !found || !ok || (len(h.gateways) > 0 && !h.gateways[gateway]) {
		return netip.Addr{}, false
	}
	client, ok := forwardedIP(rest[strings.LastIndexByte(rest, ',')+1:])
	return client, ok && !h.gateways[client]
}
