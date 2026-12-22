package policy

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"cilium-knock-controller/internal/grants"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

func TestSourceFilters(t *testing.T) {
	deny, err := makeFilter(nil, nil)
	if err != nil || deny.Policy != "Allow" || !slices.Equal(deny.Ranges, []string{emptyIPv4, emptyIPv6}) {
		t.Fatalf("empty grant set: %+v, %v", deny, err)
	}
	ips := []netip.Addr{netip.MustParseAddr("2001:db8::c"), netip.MustParseAddr("::ffff:192.0.2.5"), netip.MustParseAddr("192.0.2.5")}
	allow, err := makeFilter(ips, nil)
	if err != nil || allow.Policy != "Allow" || !slices.Equal(allow.Ranges, []string{"192.0.2.5/32", "2001:db8::c/128"}) {
		t.Fatalf("individual grants: %+v, %v", allow, err)
	}
	if _, err := makeFilter([]netip.Addr{{}}, nil); err == nil {
		t.Error("invalid grant accepted")
	}
	for _, test := range []struct {
		address string
		want    []string
	}{
		{"2001:db8::c", []string{"2001:db8::c/128", emptyIPv4}},
		{"192.0.2.5", []string{"192.0.2.5/32", emptyIPv6}},
	} {
		got, err := makeFilter([]netip.Addr{netip.MustParseAddr(test.address)}, nil)
		if err != nil || got.Policy != "Allow" || !slices.Equal(got.Ranges, test.want) {
			t.Errorf("single-family grant: %+v, %v", got, err)
		}
	}
}

func resource(gvr schema.GroupVersionResource, kind, name string, spec map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	obj.SetAPIVersion(gvr.GroupVersion().String())
	obj.SetKind(kind)
	obj.SetName(name)
	if gvr != classes {
		obj.SetNamespace("test")
	}
	return obj
}

func fixture(t *testing.T) (*Publisher, *fake.FakeDynamicClient) {
	t.Helper()
	class := resource(classes, "GatewayClass", "protected", map[string]any{
		"controllerName": "io.cilium/gateway-controller",
		"parametersRef":  map[string]any{"group": "cilium.io", "kind": "CiliumGatewayClassConfig", "name": "filters", "namespace": "gateway-system"},
	})
	config := resource(configs, "CiliumGatewayClassConfig", "filters", map[string]any{
		"service": map[string]any{"type": "LoadBalancer", "externalTrafficPolicy": "Local"},
	})
	config.SetNamespace("gateway-system")
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		classes: "GatewayClassList", classes.GroupVersion().WithResource("gateways"): "GatewayList",
	}, class, config)
	p, err := New(client, "protected", "")
	if err != nil {
		t.Fatal(err)
	}
	return p, client
}

func TestPublishWithoutWaitingForCilium(t *testing.T) {
	p, client := fixture(t)
	ctx := context.Background()
	ip := netip.MustParseAddr("192.0.2.7")
	grants := []netip.Addr{ip}
	if err := p.Apply(ctx, grants); err != nil {
		t.Fatal(err)
	}
	config := client.Resource(configs).Namespace("gateway-system")
	cfg, err := config.Get(ctx, "filters", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ranges, _, _ := unstructured.NestedStringSlice(cfg.Object, "spec", "service", "loadBalancerSourceRanges")
	traffic, _, _ := unstructured.NestedString(cfg.Object, "spec", "service", "externalTrafficPolicy")
	if !slices.Equal(ranges, []string{"192.0.2.7/32", emptyIPv6}) || traffic != "Local" {
		t.Fatalf("unexpected published config: %v", cfg.Object["spec"])
	}
	client.ClearActions()
	if err := p.Apply(ctx, grants); err != nil {
		t.Fatal(err)
	}

	for _, action := range client.Actions() {
		if action.GetVerb() == "patch" {
			t.Error("repeated reconcile wrote matching state")
		}
	}
	if err := p.Apply(ctx, nil); err != nil {
		t.Fatalf("publish revocation with no Gateways: %v", err)
	}
	cfg, err = config.Get(ctx, "filters", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ranges, _, err = unstructured.NestedStringSlice(cfg.Object, "spec", "service", "loadBalancerSourceRanges")
	if err != nil || !slices.Equal(ranges, []string{emptyIPv4, emptyIPv6}) {
		t.Fatalf("empty class retained stale policy: ranges %v, err %v", ranges, err)
	}
}

func TestPublishChecksPatchResponse(t *testing.T) {
	for _, field := range []string{"ranges", "policy", "owner", "reordered"} {
		t.Run(field, func(t *testing.T) {
			p, client := fixture(t)
			response := resource(configs, "CiliumGatewayClassConfig", "filters", nil)
			response.SetNamespace("gateway-system")
			response.SetAnnotations(map[string]string{ownerAnnotation: p.className})
			service := map[string]any{
				"loadBalancerSourceRanges":       []any{emptyIPv6, emptyIPv4},
				"loadBalancerSourceRangesPolicy": "Allow",
			}
			response.Object["spec"] = map[string]any{"service": service}
			wantErr := grants.ErrWriteMismatch
			switch field {
			case "ranges":
				service["loadBalancerSourceRanges"] = []any{"192.0.2.4/32", emptyIPv6}
			case "policy":
				service["loadBalancerSourceRangesPolicy"] = "Deny"
			case "owner":
				response.SetAnnotations(nil)
			case "reordered":
				wantErr = nil
			}
			client.PrependReactor("patch", configs.Resource, func(clienttesting.Action) (bool, runtime.Object, error) {
				return true, response, nil
			})
			if err := p.Apply(t.Context(), nil); !errors.Is(err, wantErr) {
				t.Fatalf("unexpected patch result for %s: %v", field, err)
			}
		})
	}
}

func TestStaticCIDRsAcrossPublication(t *testing.T) {
	_, client := fixture(t)
	ctx := context.Background()
	for _, tc := range []struct {
		config string
		grants []netip.Addr
		want   []string
	}{
		{"192.0.2.0/24, 2001:db8::7/128,192.0.2.0/24", []netip.Addr{netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("2001:db8::7")}, []string{"192.0.2.0/24", "198.51.100.9/32", "2001:db8::7/128"}},
		{"192.0.2.0/24,2001:db8::7/128", nil, []string{"192.0.2.0/24", "2001:db8::7/128"}},
		{"192.0.2.0/24", nil, []string{"192.0.2.0/24", emptyIPv6}},
		{"", nil, []string{emptyIPv4, emptyIPv6}},
	} {
		p, err := New(client, "protected", tc.config)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Apply(ctx, tc.grants); err != nil {
			t.Fatal(err)
		}
		cfg, err := client.Resource(configs).Namespace("gateway-system").Get(ctx, "filters", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := unstructured.NestedStringSlice(cfg.Object, "spec", "service", "loadBalancerSourceRanges")
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("configured %q: published %v, want %v (error %v)", tc.config, got, tc.want, err)
		}
	}
	for _, invalid := range []string{"192.0.2.1", "192.0.2.1/24", "192.0.2.0/24,", "::ffff:192.0.2.1/128"} {
		if _, err := New(client, "protected", invalid); err == nil {
			t.Errorf("accepted invalid static CIDR configuration %q", invalid)
		}
	}
}

func TestGrantAndRevokeWithMixedListeners(t *testing.T) {
	gateways := classes.GroupVersion().WithResource("gateways")
	gw := resource(gateways, "Gateway", "mixed", map[string]any{
		"gatewayClassName": "protected",
		"listeners": []any{
			map[string]any{"name": "web", "protocol": "HTTP", "port": int64(80)},
			map[string]any{"name": "ssh", "protocol": "TCP", "port": int64(22)},
			map[string]any{"name": "game", "protocol": "UDP", "port": int64(27015)},
		},
	})
	p, client := fixture(t)
	ctx := context.Background()
	if _, err := client.Resource(gateways).Namespace(gw.GetNamespace()).Create(ctx, gw, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	client.ClearActions()
	for _, grants := range [][]netip.Addr{{netip.MustParseAddr("192.0.2.7")}, nil} {
		if err := p.Apply(ctx, grants); err != nil {
			t.Fatal(err)
		}
	}
	for _, action := range client.Actions() {
		if action.GetResource() == gateways {
			t.Fatalf("publishing source ranges accessed Gateway inventory: %s", action.GetVerb())
		}
	}
}

func TestClassConfigValidation(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, class, patch, want string
	}{
		{"shared config", "public", "", "also referenced"},
		{"wrong controller", "protected", `{"spec":{"controllerName":"example.org/other"}}`, "expected Cilium"},
		{"wrong kind", "protected", `{"spec":{"parametersRef":{"kind":"Other"}}}`, "CiliumGatewayClassConfig"},
		{"missing namespace", "protected", `{"spec":{"parametersRef":{"namespace":null}}}`, "namespaced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, client := fixture(t)
			api := client.Resource(classes)
			if tc.class != "protected" {
				other, err := api.Get(ctx, "protected", metav1.GetOptions{})
				if err != nil {
					t.Fatal(err)
				}
				other.SetName(tc.class)
				if _, err := api.Create(ctx, other, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			} else if _, err := api.Patch(ctx, tc.class, types.MergePatchType, []byte(tc.patch), metav1.PatchOptions{}); err != nil {
				t.Fatal(err)
			}
			client.ClearActions()
			if err := p.Apply(ctx, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
			for _, action := range client.Actions() {
				if action.GetVerb() == "patch" {
					t.Error("modified config despite invalid class")
				}
			}
		})
	}
}

func TestIndependentConfigRulesLeftUntouched(t *testing.T) {
	p, client := fixture(t)
	ctx := context.Background()
	config := client.Resource(configs).Namespace("gateway-system")
	if _, err := config.Patch(ctx, "filters", types.MergePatchType, []byte(`{"spec":{"service":{"loadBalancerSourceRanges":["192.0.2.0/24"]}}}`), metav1.PatchOptions{}); err != nil {
		t.Fatal(err)
	}
	client.ClearActions()
	if err := p.Apply(ctx, nil); err == nil || !strings.Contains(err.Error(), "independent") {
		t.Fatalf("expected a conflict with existing rules, got %v", err)
	}
	for _, action := range client.Actions() {
		if action.GetVerb() == "patch" {
			t.Error("overwrote independent rules")
		}
	}
}
