// Package policy publishes grants to the Cilium configuration for a dedicated GatewayClass.
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"cilium-knock-controller/internal/grants"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
)

var (
	classes = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gatewayclasses"}
	configs = schema.GroupVersionResource{Group: "cilium.io", Version: "v2alpha1", Resource: "ciliumgatewayclassconfigs"}
)

const (
	ownerAnnotation = "knock-controller.jacobeatsspam.github.io/source-ranges-owner"
	emptyIPv4       = "255.255.255.255/32"
	emptyIPv6       = "ff02::1/128"
)

type Publisher struct {
	client      dynamic.Interface
	className   string
	staticCIDRs []netip.Prefix
}

func New(client dynamic.Interface, className, staticCIDRs string) (*Publisher, error) {
	if client == nil || className == "" {
		return nil, errors.New("configure a Kubernetes client and a dedicated GatewayClass")
	}
	var prefixes []netip.Prefix
	if strings.TrimSpace(staticCIDRs) != "" {
		for _, entry := range strings.Split(staticCIDRs, ",") {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(entry))
			if err != nil || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
				return nil, fmt.Errorf("KNOCK_ALWAYS_ALLOWED_CIDRS: expected an IPv4 or IPv6 network prefix, got %q", entry)
			}
			prefixes = append(prefixes, prefix)
		}
	}
	return &Publisher{staticCIDRs: prefixes, client: client, className: className}, nil
}

func (p *Publisher) AlwaysAllowed(ip netip.Addr) bool {
	return slices.ContainsFunc(p.staticCIDRs, func(prefix netip.Prefix) bool { return prefix.Contains(ip) })
}

type sourceFilter struct {
	Policy string   `json:"loadBalancerSourceRangesPolicy"`
	Ranges []string `json:"loadBalancerSourceRanges"`
}

func makeFilter(addrs []netip.Addr, static []netip.Prefix) (sourceFilter, error) {
	var hasIPv4, hasIPv6 bool
	ranges := make([]string, 0, len(addrs)+len(static))
	for _, prefix := range static {
		hasIPv4 = hasIPv4 || prefix.Addr().Is4()
		hasIPv6 = hasIPv6 || prefix.Addr().Is6()
		ranges = append(ranges, prefix.String())
	}
	for _, addr := range addrs {
		ip := addr.Unmap()
		if !ip.IsGlobalUnicast() || addr.Zone() != "" {
			return sourceFilter{}, fmt.Errorf("invalid grant address %q", addr)
		}
		hasIPv4 = hasIPv4 || ip.Is4()
		hasIPv6 = hasIPv6 || ip.Is6()
		ranges = append(ranges, netip.PrefixFrom(ip, ip.BitLen()).String())
	}
	// Cilium treats an empty list as unrestricted. In each empty family,
	// allow only a broadcast or multicast address, which cannot be a source IP.
	// Keep Allow throughout: Cilium updates its range map and mode separately.
	if !hasIPv4 {
		ranges = append(ranges, emptyIPv4)
	}
	if !hasIPv6 {
		ranges = append(ranges, emptyIPv6)
	}
	slices.Sort(ranges)
	return sourceFilter{"Allow", slices.Compact(ranges)}, nil
}

// Apply publishes the desired source ranges. Cilium reconciles the gateways asynchronously.
func (p *Publisher) Apply(ctx context.Context, grants []netip.Addr) error {
	want, err := makeFilter(grants, p.staticCIDRs)
	if err != nil {
		return err
	}
	config, err := p.classConfig(ctx)
	if err != nil {
		return err
	}
	return p.publish(ctx, config, want)
}

func (p *Publisher) classConfig(ctx context.Context) (types.NamespacedName, error) {
	var config types.NamespacedName
	allClasses, err := p.client.Resource(classes).List(ctx, metav1.ListOptions{})
	if err != nil {
		return config, fmt.Errorf("list GatewayClasses: %w", err)
	}
	otherClasses := make(map[types.NamespacedName]string)
	for _, class := range allClasses.Items {
		ref, _, err := unstructured.NestedStringMap(class.Object, "spec", "parametersRef")
		if err != nil {
			return config, fmt.Errorf("GatewayClass %s parametersRef: %w", class.GetName(), err)
		}
		if ref["group"] != configs.Group || ref["kind"] != "CiliumGatewayClassConfig" {
			continue
		}
		key := types.NamespacedName{Namespace: ref["namespace"], Name: ref["name"]}
		if class.GetName() != p.className {
			otherClasses[key] = class.GetName()
			continue
		}
		controller, _, _ := unstructured.NestedString(class.Object, "spec", "controllerName")
		if controller != "io.cilium/gateway-controller" {
			return config, fmt.Errorf("GatewayClass %s uses controller %s, expected Cilium", p.className, controller)
		}
		config = key
	}
	if len(validation.IsDNS1123Label(config.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(config.Name)) != 0 {
		return config, fmt.Errorf("GatewayClass %s must reference a namespaced CiliumGatewayClassConfig", p.className)
	}
	if other := otherClasses[config]; other != "" {
		return config, fmt.Errorf("config %s is also referenced by GatewayClass %s", config, other)
	}
	return config, nil
}

func (p *Publisher) publish(ctx context.Context, config types.NamespacedName, want sourceFilter) error {
	client := p.client.Resource(configs).Namespace(config.Namespace)
	cfg, err := client.Get(ctx, config.Name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get CiliumGatewayClassConfig %s: %w", config, err)
	}
	if matches, err := p.checkConfig(config, cfg, want); err != nil || matches {
		return err
	}
	change, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"resourceVersion": cfg.GetResourceVersion(), "annotations": map[string]string{ownerAnnotation: p.className},
		},
		"spec": map[string]any{"service": want},
	})
	if err != nil {
		return err
	}
	updated, err := client.Patch(ctx, config.Name, types.MergePatchType, change, metav1.PatchOptions{})
	if err != nil {
		return fmt.Errorf("publish CiliumGatewayClassConfig %s: %w", config, err)
	}
	if matches, err := p.checkConfig(config, updated, want); err != nil || !matches {
		return fmt.Errorf("CiliumGatewayClassConfig %s: %w", config, grants.ErrWriteMismatch)
	}
	return nil
}

func (p *Publisher) checkConfig(config types.NamespacedName, cfg *unstructured.Unstructured, want sourceFilter) (bool, error) {
	current, _, err := unstructured.NestedStringSlice(cfg.Object, "spec", "service", "loadBalancerSourceRanges")
	if err != nil {
		return false, err
	}
	policy, _, _ := unstructured.NestedString(cfg.Object, "spec", "service", "loadBalancerSourceRangesPolicy")
	owner := cfg.GetAnnotations()[ownerAnnotation]
	if owner != "" && owner != p.className {
		return false, fmt.Errorf("CiliumGatewayClassConfig %s source ranges belong to %s", config, owner)
	}
	if policy != "" && policy != "Allow" {
		return false, fmt.Errorf("CiliumGatewayClassConfig %s must use Allow source range policy", config)
	}
	if owner == "" && len(current) > 0 && !sameRanges(current, []string{emptyIPv4, emptyIPv6}) {
		return false, fmt.Errorf("CiliumGatewayClassConfig %s already contains independent source range rules", config)
	}
	serviceType, _, _ := unstructured.NestedString(cfg.Object, "spec", "service", "type")
	if serviceType != "" && serviceType != "LoadBalancer" {
		return false, fmt.Errorf("CiliumGatewayClassConfig %s has unsupported service type %s", config, serviceType)
	}
	return owner == p.className && policy == want.Policy && sameRanges(current, want.Ranges), nil
}

func sameRanges(have, want []string) bool {
	slices.Sort(have)
	return slices.Equal(have, want)
}
