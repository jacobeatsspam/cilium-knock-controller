package controller

import (
	"cilium-knock-controller/internal/grants"

	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

type publishFunc func(context.Context, []netip.Addr) error

func (f publishFunc) Apply(ctx context.Context, ips []netip.Addr) error { return f(ctx, ips) }

func (publishFunc) AlwaysAllowed(netip.Addr) bool { return false }

func testState(raw string) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": stateName, "namespace": "test"},
		"data":     map[string]any{stateKey: raw},
	}})
}

func TestRestartAndExpiry(t *testing.T) {
	client := testState("{}")
	ip := netip.MustParseAddr("192.0.2.5")
	var published []netip.Addr
	publish := publishFunc(func(_ context.Context, ips []netip.Addr) error { published = ips; return nil })
	first := New(client, "test", publish)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	first.now = func() time.Time { return now }
	expiry, renewed, err := first.Knock(t.Context(), "alice", ip)
	if err != nil || renewed || !expiry.Equal(now.Add(336*time.Hour)) || !slices.Equal(published, []netip.Addr{ip}) {
		t.Fatalf("knock: %v, %v, %v", expiry, err, published)
	}
	second := New(client, "test", publish)
	second.now = func() time.Time { return now }
	now = expiry.Add(-time.Second)
	entries, err := second.reconcile(t.Context(), nil)
	if err != nil || !entries[ip]["alice"].ExpiresAt.Equal(expiry) || !slices.Equal(published, []netip.Addr{ip}) {
		t.Fatalf("recovery: %v, %v, %v", entries, err, published)
	}
	mapped := netip.MustParseAddr("::ffff:192.0.2.5")
	if got, active, err := second.Status(t.Context(), "alice", mapped); err != nil || !active || !got.Equal(expiry) {
		t.Fatalf("mapped address before expiry: %v, %v, %v", got, active, err)
	}
	now = expiry
	if _, active, err := second.Status(t.Context(), "alice", ip); err != nil || active {
		t.Fatalf("grant still active at expiry: %v, %v", active, err)
	}
	if _, err := second.reconcile(t.Context(), nil); err != nil || len(published) != 0 {
		t.Fatalf("expiry: %v, %v", err, published)
	}
}

func TestRejectInvalidGrantAddresses(t *testing.T) {
	client := testState("{}")
	c := New(client, "test", &grantPolicy{})
	if _, err := c.reconcile(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	client.ClearActions()
	for _, ip := range []netip.Addr{{}, netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("2001:db8::1%eth0")} {
		if _, _, err := c.Knock(t.Context(), "alice", ip); err == nil {
			t.Errorf("accepted knock for %v", ip)
		}
		if _, active, err := c.Status(t.Context(), "alice", ip); err == nil || active {
			t.Errorf("accepted status for %v", ip)
		}
		if err := c.Revoke(t.Context(), "alice", ip); err == nil {
			t.Errorf("accepted revocation for %v", ip)
		}
	}
	if len(client.Actions()) != 0 {
		t.Fatal("invalid address reached the grant store")
	}
}

func TestMalformedStateDeniesWithoutOverwritingIt(t *testing.T) {
	for _, tc := range []struct{ name, raw, wantErr string }{
		{"invalid IP", `{"0.0.0.0/0":{"Alice":{"expiresAt":"2030-01-01T00:00:00Z"}}}`, ""},
		{"trailing object", `{}{}`, ""},
		{"missing end", `{"192.0.2.1":{}`, ""},
		{"duplicate IPv4", `{"192.0.2.4":{},"192.0.2.4":{}}`, "duplicate IP 192.0.2.4"},
		{"equivalent IPv6", `{"2001:db8::1":{"Alice":{"expiresAt":"2035-01-01T00:00:00Z"}},
			"2001:0db8::1":{"Bob":{"expiresAt":"2035-01-01T00:00:00Z"}}}`, "duplicate IP 2001:db8::1"},
		{"duplicate owner", `{"192.0.2.4":{
			"Alice":{"expiresAt":"2026-12-01T00:00:00Z"},"Alice":{"expiresAt":"2035-01-01T00:00:00Z"}}}`, "duplicate owner or field for 192.0.2.4"},
		{"duplicate expiresAt", `{"192.0.2.4":{"Alice":{
			"expiresAt":"2026-12-01T00:00:00Z","expiresAt":"2035-01-01T00:00:00Z"}}}`, "duplicate owner or field for 192.0.2.4"},
		{"duplicate duration", `{"192.0.2.4":{"Alice":{
			"expiresAt":"2035-01-01T00:00:00Z","duration":"1d","duration":"6mo"}}}`, "duplicate owner or field for 192.0.2.4"},
		{"duplicate duration with different casing", `{"192.0.2.4":{"Alice":{
			"expiresAt":"2035-01-01T00:00:00Z","duration":"1d","Duration":"6mo"}}}`, "duplicate owner or field for 192.0.2.4"},
		{"null store", `null`, "invalid grants.json"},
		{"timestamp without owner", `{"192.0.2.4":"2035-01-01T00:00:00Z"}`, "invalid grants.json"},
		{"empty owner", `{"192.0.2.4":{"":{"expiresAt":"2035-01-01T00:00:00Z"}}}`, "invalid grant owner"},
		{"blank owner", `{"192.0.2.4":{"  ":{"expiresAt":"2035-01-01T00:00:00Z"}}}`, "invalid grant owner"},
		{"empty owner map", `{"192.0.2.4":{}}`, "missing grant owner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := testState(tc.raw)
			denied := false
			c := New(client, "test", publishFunc(func(_ context.Context, ips []netip.Addr) error {
				denied = len(ips) == 0
				return nil
			}))
			_, _, err := c.Knock(t.Context(), "Carol", netip.MustParseAddr("192.0.2.1"))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !denied || c.published != nil {
				t.Errorf("malformed state: err=%v, denied=%v, confirmed=%v", err, denied, c.published != nil)
			}
			for _, action := range client.Actions() {
				if action.GetVerb() != "get" {
					t.Fatalf("unexpected ConfigMap action: %s", action.GetVerb())
				}
			}
		})
	}
}

func TestGrantFieldNamesIgnoreCaseButOwnersDoNot(t *testing.T) {
	client := testState(`{"192.0.2.4":{"Alice":{"ExpiresAt":"2035-01-01T00:00:00Z","Duration":"1d"},
		"alice":{"expiresAt":"2035-01-02T00:00:00Z"}}}`)
	_, state, err := newStore(client, "test").load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	users := state[netip.MustParseAddr("192.0.2.4")]
	if d := users["Alice"].Duration; d == nil || d.String() != "1d" || users["alice"].ExpiresAt.IsZero() {
		t.Fatal("lost a grant owner or duration")
	}
}

func TestExpandedIPv6PreservesOwners(t *testing.T) {
	client := testState(`{"2001:0DB8:0000:0000:0000:0000:0000:0001":{"Alice":{"expiresAt":"2035-01-01T00:00:00Z"}}}`)
	c := New(client, "test", &grantPolicy{})
	c.now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	ip := netip.MustParseAddr("2001:db8::1")
	if _, _, err := c.Knock(t.Context(), "Bob", ip); err != nil {
		t.Fatal(err)
	}
	obj, state, err := c.store.load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := unstructured.NestedString(obj.Object, "data", stateKey)
	if err != nil || !strings.Contains(raw, `"2001:db8::1"`) || len(state[ip]) != 2 {
		t.Fatalf("expected both owners under the compressed address: %s, %v", raw, err)
	}
}

func TestRejectedWritePreservesPublishedGrants(t *testing.T) {
	ctx := t.Context()
	client := testState("{}")
	var publications [][]netip.Addr
	c := New(client, "test", publishFunc(func(_ context.Context, ips []netip.Addr) error {
		publications = append(publications, ips)
		return nil
	}))
	alice := netip.MustParseAddr("192.0.2.1")
	bob := netip.MustParseAddr("192.0.2.2")
	expiry, _, err := c.Knock(ctx, "alice", alice)
	if err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("ConfigMap update rejected")
	client.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, rejected
	})
	if _, _, err := c.Knock(ctx, "alice", bob); !errors.Is(err, rejected) {
		t.Fatalf("knock error = %v, want write rejection", err)
	}
	if len(publications) != 1 || !slices.Equal(publications[0], []netip.Addr{alice}) {
		t.Fatalf("rejected knock changed publication history: %v", publications)
	}
	if got, active, err := c.Status(ctx, "alice", alice); err != nil || !active || !got.Equal(expiry) {
		t.Fatalf("existing grant after rejection: expiry=%v active=%v err=%v", got, active, err)
	}
	if _, active, err := c.Status(ctx, "alice", bob); err != nil || active {
		t.Fatalf("rejected grant: active=%v err=%v", active, err)
	}
}

func TestRevokeRejectsUnchangedConfigMapResponse(t *testing.T) {
	ctx := t.Context()
	client := testState("{}")
	policy := &grantPolicy{}
	c := New(client, "test", policy)
	ip := netip.MustParseAddr("192.0.2.4")
	if _, _, err := c.Knock(ctx, "alice", ip); err != nil {
		t.Fatal(err)
	}
	previous, _, err := c.store.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, previous, nil
	})
	if err := c.Revoke(ctx, "alice", ip); !errors.Is(err, grants.ErrWriteMismatch) {
		t.Fatalf("expected grant write mismatch, got %v", err)
	}
	if c.published != nil || !slices.Equal(policy.published, []netip.Addr{ip}) {
		t.Fatal("published or confirmed an unverified revocation")
	}
	if _, err := c.reconcile(ctx, nil); err != nil || c.published[ip]["alice"].ExpiresAt.IsZero() {
		t.Fatal("reconciliation did not recover the stored grant", err)
	}
}

func TestPolicyMismatchLeavesSavedRevokePending(t *testing.T) {
	ctx := t.Context()
	ip := netip.MustParseAddr("192.0.2.4")
	var attempts int
	c := New(testState("{}"), "test", publishFunc(func(_ context.Context, ips []netip.Addr) error {
		if len(ips) == 0 {
			attempts++
			if attempts == 1 {
				return grants.ErrWriteMismatch
			}
		}
		return nil
	}))
	if _, _, err := c.Knock(ctx, "alice", ip); err != nil {
		t.Fatal(err)
	}
	if err := c.Revoke(ctx, "alice", ip); !errors.Is(err, grants.ErrWriteMismatch) || c.published != nil {
		t.Fatalf("expected unconfirmed revocation, got %v", err)
	}
	if _, err := c.reconcile(ctx, nil); err != nil || attempts != 2 || c.published == nil || len(c.published) != 0 {
		t.Fatal("failed to publish the saved revocation on reconciliation", err)
	}
}

const expiryCleanupGrants = `{"192.0.2.1":{"alice":{"expiresAt":"2026-12-01T00:00:00Z"}},
	"192.0.2.2":{"bob":{"expiresAt":"2027-01-01T00:00:00Z"}}}`

func TestRejectedExpiryCleanupPublishesOnlyUnexpiredGrants(t *testing.T) {
	client := testState(expiryCleanupGrants)
	rejected := errors.New("ConfigMap update rejected")
	client.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, rejected
	})
	var published []netip.Addr
	c := New(client, "test", publishFunc(func(_ context.Context, ips []netip.Addr) error {
		published = ips
		return nil
	}))
	c.now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	if _, err := c.reconcile(t.Context(), nil); !errors.Is(err, rejected) {
		t.Fatalf("cleanup error = %v, want write rejection", err)
	}
	if !slices.Equal(published, []netip.Addr{netip.MustParseAddr("192.0.2.2")}) {
		t.Fatalf("published grants after rejected cleanup: %v", published)
	}
}

func TestExpiryCleanupRereadsAfterWriteMismatch(t *testing.T) {
	ctx := t.Context()
	client := testState(expiryCleanupGrants)
	policy := &grantPolicy{}
	c := New(client, "test", policy)
	c.now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	previous, _, err := c.store.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client.PrependReactor("update", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, previous, nil
	})
	client.ClearActions()
	if _, err := c.reconcile(ctx, nil); !errors.Is(err, grants.ErrWriteMismatch) {
		t.Fatalf("expected cleanup mismatch, got %v", err)
	}
	if !slices.Equal(policy.published, []netip.Addr{netip.MustParseAddr("192.0.2.2")}) {
		t.Fatalf("published after cleanup mismatch: %v", policy.published)
	}
	if actions := client.Actions(); len(actions) != 3 || actions[2].GetVerb() != "get" {
		t.Fatal("expected one reread after the cleanup write")
	}

	unavailable := errors.New("ConfigMap unavailable")
	reads := 0
	client.PrependReactor("get", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
		reads++
		return reads == 2, nil, unavailable
	})
	if _, err := c.reconcile(ctx, nil); !errors.Is(err, grants.ErrWriteMismatch) || !errors.Is(err, unavailable) {
		t.Fatalf("expected cleanup and reread errors, got %v", err)
	}
	if len(policy.published) != 0 || c.published != nil {
		t.Fatal("failed reread did not withdraw temporary grants")
	}
}

func TestExpiryCleanupDiscardsConflictedSnapshot(t *testing.T) {
	ctx := t.Context()
	client := testState(expiryCleanupGrants)
	client.PrependReactor("update", "configmaps", func(action clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(action.GetResource().GroupResource(), stateName, errors.New("newer revision"))
	})
	var publications [][]netip.Addr
	c := New(client, "test", publishFunc(func(_ context.Context, ips []netip.Addr) error {
		publications = append(publications, ips)
		return nil
	}))
	c.now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	if _, err := c.reconcile(ctx, nil); !apierrors.IsConflict(err) {
		t.Fatalf("cleanup error = %v, want conflict", err)
	}
	if len(publications) != 0 {
		t.Fatalf("published after conflict: %v", publications)
	}

	// The operator's revision revokes .2 and retains a different active grant.
	patch := []byte(`{"data":{"grants.json":"{\"192.0.2.3\":{\"carol\":{\"expiresAt\":\"2027-01-01T00:00:00Z\"}}}"}}`)
	if _, err := c.store.maps.Patch(ctx, stateName, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if len(publications) != 1 || !slices.Equal(publications[0], []netip.Addr{netip.MustParseAddr("192.0.2.3")}) {
		t.Fatalf("publications after rereading grant state: %v", publications)
	}
}

func TestRevokePersistsWhilePublicationIsBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		alice := netip.MustParseAddr("192.0.2.4")
		client := testState(`{"192.0.2.4":{"alice":{"expiresAt":"2035-01-01T00:00:00Z"}}}`)
		release := make(chan struct{})
		var attempts [][]netip.Addr
		c := New(client, "test", publishFunc(func(ctx context.Context, ips []netip.Addr) error {
			attempts = append(attempts, ips)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}))
		go c.Run(ctx)
		synctest.Wait()

		if err := c.Revoke(ctx, "alice", alice); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected unconfirmed revoke, got %v", err)
		}
		_, state, err := c.store.load(ctx)
		if err != nil || len(state) != 0 {
			t.Fatalf("revoke missing from storage during outage: %v, %v", state, err)
		}
		if len(attempts) != 1 || !slices.Equal(attempts[0], []netip.Addr{alice}) {
			t.Fatalf("unexpected concurrent publications: %v", attempts)
		}
		close(release)
		synctest.Wait()
		if len(attempts) < 2 || len(attempts[1]) != 0 {
			t.Fatalf("background retry did not publish the saved revoke: %v", attempts)
		}
	})
}

type slowStatusRead struct {
	dynamic.ResourceInterface
	statusCtx context.Context
}

func (r slowStatusRead) Get(ctx context.Context, name string, opts metav1.GetOptions, subresources ...string) (*unstructured.Unstructured, error) {
	obj, err := r.ResourceInterface.Get(ctx, name, opts, subresources...)
	if ctx == r.statusCtx {
		time.Sleep(4 * time.Second) // Delay the response after taking the snapshot.
	}
	return obj, err
}

func TestSlowStatusAllowsRevokeAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		alice, bob := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		policy := &grantPolicy{}
		c := New(testState("{}"), "test", policy)
		if _, _, err := c.Knock(ctx, "alice", alice); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.SelectDuration(ctx, "bob", bob, mustDuration(t, "1d")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(24*time.Hour - time.Second)
		c.store.maps = slowStatusRead{c.store.maps, t.Context()}
		done := make(chan struct{})
		go func() {
			defer close(done)
			if _, active, err := c.Status(t.Context(), "alice", alice); err == nil || active {
				t.Errorf("stale status after revoke: active=%v err=%v", active, err)
			}
		}()
		synctest.Wait()
		if err := c.Revoke(ctx, "alice", alice); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(policy.published, []netip.Addr{bob}) {
			t.Fatalf("expected only Bob before expiry, got %v", policy.published)
		}
		go c.Run(ctx)
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if len(policy.published) != 0 {
			t.Fatalf("status delayed expiry: %v", policy.published)
		}
		<-done
	})
}

func TestStatusDuringRevoke(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		ip := netip.MustParseAddr("2001:db8::1")
		c := New(testState("{}"), "test", publishFunc(func(_ context.Context, ips []netip.Addr) error {
			if len(ips) == 0 {
				time.Sleep(time.Second) // Hold publication until Status blocks and the test clock advances.
			}
			return nil
		}))
		if _, _, err := c.Knock(ctx, "alice", ip); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- c.Revoke(ctx, "alice", ip) }()
		synctest.Wait()
		_, active, err := c.Status(ctx, "alice", ip)
		if revokeErr := <-done; revokeErr != nil {
			t.Fatal(revokeErr)
		}
		if err != nil || active {
			t.Fatalf("status after pending revoke: active=%v err=%v", active, err)
		}
	})
}

func TestQueuedKnockRereadsAfterRevoke(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		ip := netip.MustParseAddr("192.0.2.4")
		c := New(testState("{}"), "test", publishFunc(func(_ context.Context, ips []netip.Addr) error {
			if len(ips) != 0 {
				t.Errorf("published a revoked address: %v", ips)
			}
			return nil
		}))
		c.publishGate <- struct{}{}
		knock := make(chan error, 1)
		go func() { _, _, err := c.Knock(ctx, "alice", ip); knock <- err }()
		synctest.Wait()
		revoke := make(chan error, 1)
		go func() { revoke <- c.Revoke(ctx, "alice", ip) }()
		synctest.Wait()
		<-c.publishGate
		if err := <-knock; err == nil {
			t.Fatal("queued knock reported success after revocation")
		}
		if err := <-revoke; err != nil {
			t.Fatal(err)
		}
	})
}

func TestPendingKnockCannotRestoreARevokedGrant(t *testing.T) {
	client := testState("{}")
	firstAttempt := make(chan struct{}, 1)
	c := New(client, "test", publishFunc(func(_ context.Context, ips []netip.Addr) error {
		if len(ips) > 0 {
			select {
			case firstAttempt <- struct{}{}:
			default:
			}
			return errors.New("pending")
		}
		return nil
	}))
	ip := netip.MustParseAddr("192.0.2.1")
	done := make(chan error, 1)
	go func() { _, _, err := c.Knock(t.Context(), "alice", ip); done <- err }()
	select {
	case <-firstAttempt:
	case <-time.After(2 * time.Second):
		t.Fatal("initial attempt did not publish")
	}
	if err := c.Revoke(t.Context(), "alice", ip); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("pending knock reported success after revocation")
	}
	entries, err := c.reconcile(t.Context(), nil)
	if err != nil || len(entries) != 0 {
		t.Fatalf("revoked state changed on retry: %v %v", entries, err)
	}
}

func TestKnockClassifiesOnlyAnUnexpiredGrantAsRenewed(t *testing.T) {
	client := testState("{}")
	attempts := 0
	c := New(client, "test", publishFunc(func(context.Context, []netip.Addr) error {
		attempts++
		if attempts == 1 {
			return errors.New("waiting for the gateway")
		}
		return nil
	}))
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.17")
	expiry, renewed, err := c.Knock(t.Context(), "alice", ip)
	if err != nil || renewed || attempts != 2 || !expiry.Equal(now.Add(336*time.Hour)) {
		t.Fatalf("first knock after publication retry: expiry=%v renewed=%v err=%v attempts=%d", expiry, renewed, err, attempts)
	}
	now = now.Add(time.Hour)
	expiry, renewed, err = c.Knock(t.Context(), "alice", ip)
	if err != nil || !renewed || !expiry.Equal(now.Add(336*time.Hour)) {
		t.Fatalf("active knock: expiry=%v renewed=%v err=%v", expiry, renewed, err)
	}
	now = expiry
	expiry, renewed, err = c.Knock(t.Context(), "alice", ip)
	if err != nil || renewed || !expiry.Equal(now.Add(336*time.Hour)) {
		t.Fatalf("expired knock: expiry=%v renewed=%v err=%v", expiry, renewed, err)
	}
}

func TestConcurrentKnocksCreateOneNewGrant(t *testing.T) {
	c := New(testState("{}"), "test", publishFunc(func(context.Context, []netip.Addr) error { return nil }))
	ip := netip.MustParseAddr("192.0.2.17")
	type result struct {
		renewed bool
		err     error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			_, renewed, err := c.Knock(t.Context(), "alice", ip)
			results <- result{renewed, err}
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || first.renewed == second.renewed {
		t.Fatalf("expected one new grant and one renewal: %+v %+v", first, second)
	}
}

func mustDuration(t *testing.T, raw string) grants.Duration {
	t.Helper()
	d, err := grants.ParseDuration(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDurationSelectionAndReadOnlyStatusAcrossRestart(t *testing.T) {
	ctx := t.Context()
	client := testState("{}")
	publications := 0
	publish := publishFunc(func(context.Context, []netip.Addr) error { publications++; return nil })
	now := time.Date(2026, 1, 30, 23, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.31")
	newController := func() *Controller {
		c := New(client, "test", publish)
		c.now = func() time.Time { return now }
		return c
	}
	c := newController()
	if _, active, err := c.Status(ctx, "alice", ip); err == nil || active {
		t.Fatal("status succeeded before confirmation")
	}
	if _, active, err := c.RenewKnock(ctx, "alice", ip); err != nil || active {
		t.Fatalf("absent reknock: active=%v, err=%v", active, err)
	}

	selected := mustDuration(t, "1mo")
	expiry, created, err := c.SelectDuration(ctx, "alice", ip, selected)
	want := time.Date(2026, 2, 28, 23, 0, 0, 0, time.UTC)
	if err != nil || !created || !expiry.Equal(want) {
		t.Fatalf("selection = %v, %v", expiry, err)
	}
	now = now.Add(2 * time.Hour)
	if got, created, err := c.SelectDuration(ctx, "alice", ip, mustDuration(t, "1d")); err != nil || created || !got.Equal(want) {
		t.Fatalf("duplicate submission changed the choice or expiry: %v, %v", got, err)
	}
	if got, active, err := c.RenewKnock(ctx, "alice", ip); err != nil || !active || !got.Equal(want) {
		t.Fatalf("month-end reknock shortened prior expiry: %v, %v, %v", got, active, err)
	}
	c = newController()
	if _, err := c.reconcile(ctx, nil); err != nil {
		t.Fatal(err)
	}
	now = time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	client.ClearActions()
	before := publications
	if got, active, err := c.Status(ctx, "alice", ip); err != nil || !active || !got.Equal(want) {
		t.Fatalf("recovered status: %v, %v, %v", got, active, err)
	}
	if actions := client.Actions(); len(actions) != 1 || actions[0].GetVerb() != "get" || publications != before {
		t.Fatal("status changed policy or grant state")
	}
	want = now.AddDate(0, 1, 0)
	if got, active, err := c.RenewKnock(ctx, "alice", ip); err != nil || !active || !got.Equal(want) {
		t.Fatalf("reknock failed to reuse stored selection: %v, %v, %v", got, active, err)
	}
	now = now.Add(24 * time.Hour)
	want = now.AddDate(0, 1, 0)
	if got, active, err := c.Knock(ctx, "alice", ip); err != nil || !active || !got.Equal(want) {
		t.Fatalf("API knock did not use stored selection: %v, %v, %v", got, active, err)
	}
	now = want
	if _, active, err := c.Status(ctx, "alice", ip); err != nil || active {
		t.Fatalf("expired status: %v, %v", active, err)
	}
	if _, active, err := c.RenewKnock(ctx, "alice", ip); err != nil || active {
		t.Fatalf("expired reknock revived grant: %v, %v", active, err)
	}
	_, state, err := c.store.load(ctx)
	if err != nil || len(state) != 0 {
		t.Fatalf("expired state = %+v, %v", state, err)
	}
}

func TestManualRevocationRemovesDurationBeforeNewGrant(t *testing.T) {
	client := testState("{}")
	ctx := t.Context()
	c := New(client, "test", publishFunc(func(context.Context, []netip.Addr) error { return nil }))
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.0.2.44")
	if _, _, err := c.SelectDuration(ctx, "alice", ip, mustDuration(t, "3d")); err != nil {
		t.Fatal(err)
	}
	obj, _, err := c.store.load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(obj.Object, "{}", "data", stateKey); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.maps.Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, active, err := c.Status(ctx, "alice", ip); err == nil || active {
		t.Fatal("status accepted an unconfirmed external revocation")
	}
	if expiry, active, err := c.Knock(ctx, "alice", ip); err != nil || active || !expiry.Equal(now.Add(336*time.Hour)) {
		t.Fatalf("orphaned selection affected replacement grant: %v, %v, %v", expiry, active, err)
	}
	_, state, err := c.store.load(ctx)
	if err != nil || state[ip]["alice"].Duration != nil {
		t.Fatalf("stale selection: %+v, %v", state, err)
	}
	now = now.Add(24 * time.Hour)
	if got, active, err := c.RenewKnock(ctx, "alice", ip); err != nil || !active || !got.Equal(now.Add(336*time.Hour)) {
		t.Fatalf("default renewal: %v, %v, %v", got, active, err)
	}
}

func TestRunPublishesAtExpiryAndOnInvalidation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	events := make(chan []netip.Addr, 8)
	c := New(testState("{}"), "test", publishFunc(func(_ context.Context, ips []netip.Addr) error {
		events <- ips
		return nil
	}))
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx) }()
	next := func() []netip.Addr {
		t.Helper()
		select {
		case ips := <-events:
			return ips
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for publication")
			return nil
		}
	}
	if len(next()) != 0 {
		t.Fatal("startup did not publish empty state")
	}
	ip := netip.MustParseAddr("192.0.2.80")
	_, err := c.reconcile(ctx, func(state grantState, now time.Time) bool {
		state.set(ip, "alice", record{ExpiresAt: now.Add(150 * time.Millisecond)})
		return true
	})
	if err != nil || !slices.Equal(next(), []netip.Addr{ip}) {
		t.Fatal("in-process grant was not published", err)
	}
	if len(next()) != 0 {
		t.Fatal("timer did not withdraw access at expiry")
	}
	select {
	case <-events:
		t.Fatal("unexpected reconciliation while idle")
	case <-time.After(2100 * time.Millisecond):
	}
	c.Invalidate()
	if len(next()) != 0 {
		t.Fatal("invalidation published unexpected sources")
	}
	cancel()
	<-done
}
