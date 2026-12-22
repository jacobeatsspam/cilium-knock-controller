package controller

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"cilium-knock-controller/internal/grants"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/util/retry"
)

const stateName = "knock-grants"
const stateKey = "grants.json"

var errReadGrantState = errors.New("read grant state")

type store struct {
	maps   dynamic.ResourceInterface
	writes chan struct{}
}

func newStore(client dynamic.Interface, namespace string) store {
	return store{
		maps:   client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}).Namespace(namespace),
		writes: make(chan struct{}, 1),
	}
}

type record struct {
	ExpiresAt time.Time        `json:"expiresAt"`
	Duration  *grants.Duration `json:"duration,omitempty"`
}

type grantState map[netip.Addr]map[string]record

func validSource(ip netip.Addr) bool {
	return ip.Zone() == "" && ip.Unmap().IsGlobalUnicast()
}

func (state grantState) set(ip netip.Addr, user string, grant record) {
	if state[ip] == nil {
		state[ip] = make(map[string]record)
	}
	state[ip][user] = grant
}

func (state grantState) prune(now time.Time) bool {
	changed := false
	for ip, users := range state {
		for user, grant := range users {
			if !now.Before(grant.ExpiresAt) {
				delete(users, user)
				changed = true
			}
		}
		if len(users) == 0 {
			delete(state, ip)
			changed = true
		}
	}
	return changed
}

func (s store) load(ctx context.Context) (*unstructured.Unstructured, grantState, error) {
	obj, err := s.maps.Get(ctx, stateName, metav1.GetOptions{})
	if err != nil {
		return nil, nil, err
	}
	raw, found, err := unstructured.NestedString(obj.Object, "data", stateKey)
	if err != nil || !found {
		return nil, nil, fmt.Errorf("ConfigMap %s must contain data[%q]", stateName, stateKey)
	}
	// Decode directly into address keys so different spellings of one IP also collide.
	var state grantState
	err = jsonv2.Unmarshal([]byte(raw), &state, jsonv2.MatchCaseInsensitiveNames(true), json.MatchCaseSensitiveDelimiter(true))
	// Only report the IP. Nested JSON paths can contain user IDs.
	if syntax, ok := errors.AsType[*jsontext.SyntacticError](err); ok && errors.Is(err, jsontext.ErrDuplicateName) {
		for key := range syntax.JSONPointer.Tokens() {
			ip, err := netip.ParseAddr(key)
			if err != nil {
				break
			}
			if syntax.JSONPointer.Parent() == "" {
				return nil, nil, fmt.Errorf("invalid %s: duplicate IP %s", stateKey, ip)
			}
			return nil, nil, fmt.Errorf("invalid %s: duplicate owner or field for %s", stateKey, ip)
		}
	}
	if err != nil || state == nil {
		return nil, nil, fmt.Errorf("invalid %s: expected IPs mapped to per-user grants", stateKey)
	}
	for ip, users := range state {
		if !validSource(ip) || ip != ip.Unmap() {
			return nil, nil, fmt.Errorf("invalid grant address %q", ip)
		}
		if len(users) == 0 {
			return nil, nil, fmt.Errorf("missing grant owner for %s", ip)
		}
		for user, grant := range users {
			if !grants.ValidOwner(user) {
				return nil, nil, fmt.Errorf("invalid grant owner for %s", ip)
			}
			if grant.ExpiresAt.IsZero() {
				return nil, nil, fmt.Errorf("missing grant expiry for %s", ip)
			}
		}
	}
	return obj, state, nil
}

// change returns only durable, unexpired grants. A caller's edit must be saved
// before publication. Removing expired records from storage can be retried.
func (s store) change(ctx context.Context, clock func() time.Time, edit func(grantState, time.Time) bool) (grantState, error) {
	// Serialize local edits and expiry cleanup. External edits still need conflict retries.
	select {
	case s.writes <- struct{}{}:
		defer func() { <-s.writes }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var result grantState
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		obj, state, err := s.load(ctx)
		if err != nil {
			return fmt.Errorf("%w: %w", errReadGrantState, err)
		}
		now := clock().UTC()
		changed := state.prune(now)
		if edit == nil {
			result = state
		} else if edit(state, now) {
			changed = true
		}
		if changed {
			data, err := json.Marshal(state)
			if err != nil {
				return err
			}
			want := string(data)
			if err := unstructured.SetNestedField(obj.Object, want, "data", stateKey); err != nil {
				return err
			}
			updated, err := s.maps.Update(ctx, obj, metav1.UpdateOptions{})
			if err != nil {
				return err
			}
			stored, _, err := unstructured.NestedString(updated.Object, "data", stateKey)
			if err != nil || stored != want {
				return fmt.Errorf("ConfigMap %s: %w", stateName, grants.ErrWriteMismatch)
			}
		}
		result = state
		return nil
	})
	if apierrors.IsConflict(err) || errors.Is(err, grants.ErrWriteMismatch) {
		// Even the cleanup snapshot may be stale.
		return nil, err
	}
	return result, err
}
