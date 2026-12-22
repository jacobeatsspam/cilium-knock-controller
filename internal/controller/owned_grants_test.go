package controller

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"cilium-knock-controller/internal/grants"
	"cilium-knock-controller/internal/knock"
)

type grantPolicy struct {
	published []netip.Addr
	static    netip.Prefix
}

func (p *grantPolicy) Apply(_ context.Context, ips []netip.Addr) error {
	p.published = ips
	return nil
}

func (p *grantPolicy) AlwaysAllowed(ip netip.Addr) bool { return p.static.Contains(ip) }

func TestManageOnlyOwnGrantsFromAnotherNetwork(t *testing.T) {
	const secret = "test-shared-secret-for-the-knock-proxy"
	policy := &grantPolicy{static: netip.MustParsePrefix("2001:db8:1::/64")}
	c := New(testState("{}"), "test", policy)
	handler, err := knock.NewHandler(c, knock.ProxyConfig{Secret: secret}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	const hotel, home, office, other = "192.0.2.1", "192.0.2.2", "2001:db8:1::1", "192.0.2.4"
	request := func(user, from, method, path, form string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, "https://knock.example.test"+path, strings.NewReader(form))
		req.SetBasicAuth(user, secret)
		req.Header.Set("X-Forwarded-For", from+", 192.0.2.254")
		if method == http.MethodPost {
			get := httptest.NewRequest("GET", "https://knock.example.test/revoke", nil)
			get.Header = req.Header.Clone()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, get)
			for _, cookie := range w.Result().Cookies() {
				req.AddCookie(cookie)
			}
			req.Header.Set("X-CSRF-Token", w.Header().Get("X-CSRF-Token"))
			req.Header.Set("Origin", "https://knock.example.test")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s from %s: got %d, want %d", method, path, from, w.Code, want)
		}
		return w.Body.String()
	}
	for _, ip := range []string{hotel, home, office} {
		request("Alice", ip, "POST", "/", "action=grant", 201)
	}
	for _, ip := range []string{hotel, other} {
		request("Bob", ip, "POST", "/", "action=grant", 201)
	}
	list := request("Alice", home, "GET", "/revoke", "", 200)
	if !strings.Contains(list, hotel) || !strings.Contains(list, home) || strings.Contains(list, office) || strings.Contains(list, other) {
		t.Fatal("unexpected grant choices for Alice", list)
	}
	// An expired form, another user's IP, or a permanent exception cannot delete Bob's grant.
	request("Alice", home, "POST", "/revoke", "ip="+other+"&user=Bob", 400)
	request("Alice", home, "POST", "/revoke", "ip="+other, 303)
	request("Alice", home, "POST", "/revoke", "ip="+url.QueryEscape(office), 403)
	request("Alice", home, "POST", "/revoke", "ip="+hotel, 303)
	list = request("Alice", home, "GET", "/revoke", "", 200)
	if strings.Contains(list, hotel) || !strings.Contains(list, home) {
		t.Fatal("remote revocation removed the wrong grant")
	}
	bob := request("Bob", other, "GET", "/revoke", "", 200)
	if !strings.Contains(bob, hotel) || !strings.Contains(bob, other) || !slices.Contains(policy.published, netip.MustParseAddr(hotel)) {
		t.Fatal("Alice's changes affected Bob's grants")
	}
	request("Bob", other, "POST", "/revoke", "ip="+hotel, 303)
	if slices.Contains(policy.published, netip.MustParseAddr(hotel)) {
		t.Fatal("hotel IP still published after its last owner revoked")
	}
}

func TestOverlappingExpiriesSurviveRestart(t *testing.T) {
	ctx := t.Context()
	client := testState("{}")
	policy := &grantPolicy{}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c := New(client, "test", policy)
	c.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.44")
	alice, created, err := c.SelectDuration(ctx, "Alice", ip, mustDuration(t, "1d"))
	if err != nil || !created {
		t.Fatal("expected new grant for Alice", err)
	}
	bob, created, err := c.SelectDuration(ctx, "Bob", ip, mustDuration(t, "2w"))
	if err != nil || !created {
		t.Fatal("expected new grant for Bob", err)
	}
	c = New(client, "test", policy)
	c.now = func() time.Time { return now }
	now = alice
	if _, err := c.reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, active, err := c.Status(ctx, "Alice", ip); err != nil || active {
		t.Fatal("expired owner still active", err)
	}
	if _, active, err := c.RenewKnock(ctx, "Alice", ip); err != nil || active {
		t.Fatal("Alice could renew using Bob's grant", err)
	}
	if got, active, err := c.Status(ctx, "Bob", ip); err != nil || !active || !bob.Equal(got) || !slices.Equal(policy.published, []netip.Addr{ip}) {
		t.Fatal("other owner's grant was not preserved", got, err)
	}
	now = bob
	if _, err := c.reconcile(ctx, nil); err != nil || len(policy.published) != 0 {
		t.Fatal("last owner's expiry did not withdraw the IP", err)
	}
}

func TestPermanentlyAllowedGrantCannotBeRevoked(t *testing.T) {
	c := New(testState("{}"), "test", &grantPolicy{static: netip.MustParsePrefix("192.0.2.0/24")})
	ip := netip.MustParseAddr("192.0.2.1")
	if _, _, err := c.Knock(t.Context(), "Alice", ip); err != nil {
		t.Fatal(err)
	}
	if err := c.Revoke(t.Context(), "Alice", ip); !errors.Is(err, grants.ErrPermanent) {
		t.Fatal(err)
	}
	if _, active, err := c.Status(t.Context(), "Alice", ip); err != nil || !active {
		t.Fatal("permanent range lost its saved grant", err)
	}
}
