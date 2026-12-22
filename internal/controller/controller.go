// Package controller publishes persisted IP grants to a dedicated Cilium gateway class.
package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"cilium-knock-controller/internal/grants"
	"k8s.io/client-go/dynamic"
)

type Publisher interface {
	Apply(context.Context, []netip.Addr) error
	AlwaysAllowed(netip.Addr) bool
}

type Controller struct {
	store       store
	publisher   Publisher
	publishGate chan struct{}
	wake        chan struct{}
	schedule    chan struct{}
	earliest    atomic.Pointer[time.Time]
	published   grantState // protected by publishGate; nil when publication is unconfirmed
	now         func() time.Time
}

func New(client dynamic.Interface, namespace string, publisher Publisher) *Controller {
	return &Controller{
		store:       newStore(client, namespace),
		publisher:   publisher,
		publishGate: make(chan struct{}, 1),
		wake:        make(chan struct{}, 1),
		schedule:    make(chan struct{}, 1),
		now:         time.Now,
	}
}

// Save the edit before waiting for the publisher. A request can time out in
// that queue and leave its change for the background reconciler to publish.
func (c *Controller) reconcile(ctx context.Context, edit func(grantState, time.Time) bool) (grantState, error) {
	var editErr error
	if edit != nil {
		_, editErr = c.store.change(ctx, c.now, edit)
		if editErr != nil && !errors.Is(editErr, errReadGrantState) {
			slog.Warn("could not save grant change", "error", editErr)
			if !errors.Is(editErr, grants.ErrWriteMismatch) {
				return nil, editErr
			}
		}
	}
	select {
	case c.publishGate <- struct{}{}:
		defer func() { <-c.publishGate }()
	case <-ctx.Done():
		return nil, errors.Join(editErr, ctx.Err())
	}
	if errors.Is(editErr, grants.ErrWriteMismatch) {
		c.published = nil
		return nil, editErr
	}
	entries, err := c.publish(ctx)
	if editErr != nil {
		// A failed read still needs fail-closed reconciliation, but the edit wasn't saved.
		return nil, errors.Join(editErr, err)
	}
	return entries, err
}

// The gate must be held from this fresh read through Apply. An earlier
// snapshot could restore a grant revoked while publication was queued.
func (c *Controller) publish(ctx context.Context) (grantState, error) {
	entries, storeErr := c.store.change(ctx, c.now, nil)
	if errors.Is(storeErr, errReadGrantState) {
		c.published = nil
		return nil, errors.Join(storeErr, c.publisher.Apply(ctx, nil))
	}
	if errors.Is(storeErr, grants.ErrWriteMismatch) {
		// Enforce expiry from the stored grants without retrying the cleanup write here.
		_, fresh, err := c.store.load(ctx)
		if err != nil {
			c.published = nil
			return nil, errors.Join(storeErr, err, c.publisher.Apply(ctx, nil))
		}
		fresh.prune(c.now())
		entries = fresh
	}
	if storeErr != nil && entries == nil {
		slog.Warn("could not clean up expired grants", "error", storeErr)
		return nil, storeErr
	}
	var earliest time.Time
	for _, users := range entries {
		for _, grant := range users {
			if earliest.IsZero() || grant.ExpiresAt.Before(earliest) {
				earliest = grant.ExpiresAt
			}
		}
	}
	old := c.earliest.Swap(&earliest)
	if old == nil || !old.Equal(earliest) {
		select {
		case c.schedule <- struct{}{}:
		default:
		}
	}
	err := c.publisher.Apply(ctx, slices.Collect(maps.Keys(entries)))
	if err == nil {
		c.published = entries
	} else {
		c.published = nil
		if errors.Is(err, grants.ErrWriteMismatch) {
			slog.Warn("could not confirm gateway policy", "error", err)
			return nil, errors.Join(storeErr, err)
		}
	}
	return entries, errors.Join(storeErr, err)
}

// Invalidate requests policy reconciliation after a relevant Kubernetes object changes.
func (c *Controller) Invalidate() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Controller) Run(ctx context.Context) {
	const resync = time.Minute
	const maxRetry = 10 * time.Second
	retry := time.Second
	var previous string
	for ctx.Err() == nil {
		_, err := c.reconcile(ctx, nil)
		delay := resync
		if err != nil {
			if err.Error() != previous {
				slog.Warn("gateway policy pending", "reason", err)
				previous = err.Error()
			}
			delay = retry
			retry = min(2*retry, maxRetry)
		} else {
			if previous != "" {
				slog.Info("gateway policy reconciled")
				previous = ""
			}
			retry = time.Second
		}
		deadline := c.now().Add(delay)
	wait:
		for {
			delay = deadline.Sub(c.now())
			if expiry := c.earliest.Load(); expiry != nil && !expiry.IsZero() {
				untilExpiry := expiry.Sub(c.now())
				if untilExpiry > 0 || err == nil {
					delay = min(delay, untilExpiry)
				}
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				break wait
			case <-c.wake:
				timer.Stop()
				break wait
			case <-c.schedule:
				timer.Stop()
			}
		}
	}
}

// List returns the user's active, revocable grants without renewing them.
func (c *Controller) List(ctx context.Context, user string) (grants.Entries, error) {
	if !grants.ValidOwner(user) {
		return nil, errors.New("invalid grant owner")
	}
	_, state, err := c.store.load(ctx)
	if err != nil {
		return nil, err
	}
	active := make(grants.Entries)
	now := c.now()
	for ip, users := range state {
		if expiry := users[user].ExpiresAt; now.Before(expiry) && !c.publisher.AlwaysAllowed(ip) {
			active[ip] = expiry
		}
	}
	return active, nil
}

// Status reads the last published grant without renewing it or publishing policy.
func (c *Controller) Status(ctx context.Context, user string, ip netip.Addr) (time.Time, bool, error) {
	if !grants.ValidOwner(user) {
		return time.Time{}, false, errors.New("invalid grant owner")
	}
	if !validSource(ip) {
		return time.Time{}, false, fmt.Errorf("invalid source address %q", ip)
	}
	ip = ip.Unmap()
	// Slow status reads must not block revocations or scheduled expiry.
	_, state, err := c.store.load(ctx)
	if err != nil {
		return time.Time{}, false, err
	}
	select {
	case c.publishGate <- struct{}{}:
		defer func() { <-c.publishGate }()
	case <-ctx.Done():
		return time.Time{}, false, ctx.Err()
	}
	if c.published == nil {
		return time.Time{}, false, errors.New("gateway policy pending")
	}
	now := c.now().UTC()
	expiry, published := state[ip][user].ExpiresAt, c.published[ip][user].ExpiresAt
	if !now.Before(expiry) && !now.Before(published) {
		return time.Time{}, false, nil
	}
	if !expiry.Equal(published) {
		return time.Time{}, false, errors.New("grant change pending")
	}
	return expiry, true, nil
}

// Knock creates a default grant or renews the user's existing choice.
func (c *Controller) Knock(ctx context.Context, user string, ip netip.Addr) (time.Time, bool, error) {
	return c.knock(ctx, user, ip, true)
}

// RenewKnock renews an existing grant following authentication. A source with
// an absent or expired grant must select a duration before access is granted.
func (c *Controller) RenewKnock(ctx context.Context, user string, ip netip.Addr) (time.Time, bool, error) {
	expiry, _, err := c.knock(ctx, user, ip, false)
	return expiry, !expiry.IsZero(), err
}

func (c *Controller) knock(ctx context.Context, user string, ip netip.Addr, create bool) (time.Time, bool, error) {
	return c.changeGrant(ctx, user, ip, func(state grantState, ip netip.Addr, now time.Time) (bool, error) {
		previous, active := state[ip][user]
		if !active && !create {
			return false, nil
		}
		expiry := now.Add(grants.DefaultLifetime)
		if previous.Duration != nil {
			var err error
			expiry, err = previous.Duration.Expiry(now)
			if err != nil {
				return false, err
			}
		}
		if expiry.Before(previous.ExpiresAt) {
			expiry = previous.ExpiresAt
		}
		state.set(ip, user, record{ExpiresAt: expiry, Duration: previous.Duration})
		return !active || !previous.ExpiresAt.Equal(expiry), nil
	})
}

// SelectDuration returns the expiry and whether this request created the user’s grant.
func (c *Controller) SelectDuration(ctx context.Context, user string, ip netip.Addr, duration grants.Duration) (time.Time, bool, error) {
	expiry, wasActive, err := c.changeGrant(ctx, user, ip, func(state grantState, ip netip.Addr, now time.Time) (bool, error) {
		if _, active := state[ip][user]; active {
			return false, nil
		}
		expiry, err := duration.Expiry(now)
		if err != nil {
			return false, err
		}
		state.set(ip, user, record{ExpiresAt: expiry, Duration: &duration})
		return true, nil
	})
	return expiry, err == nil && !wasActive, err
}

func (c *Controller) Revoke(ctx context.Context, user string, ip netip.Addr) error {
	if c.publisher.AlwaysAllowed(ip.Unmap()) {
		return grants.ErrPermanent
	}
	_, _, err := c.changeGrant(ctx, user, ip, func(state grantState, ip netip.Addr, _ time.Time) (bool, error) {
		_, active := state[ip][user]
		delete(state[ip], user)
		if len(state[ip]) == 0 {
			delete(state, ip)
		}
		return active, nil
	})
	return err
}

func (c *Controller) changeGrant(ctx context.Context, user string, ip netip.Addr, change func(grantState, netip.Addr, time.Time) (bool, error)) (time.Time, bool, error) {
	if !grants.ValidOwner(user) {
		return time.Time{}, false, errors.New("invalid grant owner")
	}
	if !validSource(ip) {
		return time.Time{}, false, fmt.Errorf("invalid source address %q", ip)
	}
	ip = ip.Unmap()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var wasActive, wantActive bool
	var changeErr error
	edit := func(state grantState, now time.Time) bool {
		_, wasActive = state[ip][user]
		var changed bool
		changed, changeErr = change(state, ip, now)
		_, wantActive = state[ip][user]
		return changed
	}
	for {
		entries, err := c.reconcile(ctx, edit)
		if entries == nil || changeErr != nil {
			if err != nil {
				c.Invalidate()
			}
			return time.Time{}, false, errors.Join(err, changeErr)
		}
		// A retry observes the durable state so a later revoke always wins.
		edit = nil
		grant, active := entries[ip][user]
		if active != wantActive {
			return time.Time{}, false, errors.New("grant changed while policy was pending")
		}
		if err == nil {
			return grant.ExpiresAt, wasActive, nil
		}
		select {
		case <-ctx.Done():
			c.Invalidate()
			return time.Time{}, false, fmt.Errorf("gateway policy pending: %w", err)
		case <-time.After(300 * time.Millisecond):
		}
	}
}
