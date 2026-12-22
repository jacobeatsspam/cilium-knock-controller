package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// run.sh provisions the cluster and client network namespaces before invoking these tests.
func cluster(t *testing.T) string {
	t.Helper()
	name := os.Getenv("E2E_RUN")
	if name == "" {
		t.Skip("run with test/e2e/run.sh")
	}
	return name
}

func output(t *testing.T, cmd *exec.Cmd) string {
	t.Helper()
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v", cmd.String(), err)
	}
	return strings.TrimSpace(string(data))
}

func cli(t *testing.T, name string, args ...string) string {
	t.Helper()
	return output(t, exec.Command(name, args...))
}

func clientIP(t *testing.T, container string) string {
	t.Helper()
	return cli(t, "docker", "inspect", "--format", `{{(index .NetworkSettings.Networks "`+cluster(t)+`").IPAddress}}`, container)
}

func fixture(t *testing.T, container string, args ...string) {
	t.Helper()
	t.Log(cli(t, "docker", append([]string{"exec", container, "fixture"}, args...)...))
}

type record struct{ ExpiresAt time.Time }

func grantStore(t *testing.T) map[string]map[string]record {
	t.Helper()
	raw := cli(t, "kubectl", "get", "configmap", "knock-grants", "-o", `jsonpath={.data.grants\.json}`)
	var grants map[string]map[string]record
	if err := json.Unmarshal([]byte(raw), &grants); err != nil || grants == nil {
		t.Fatalf("invalid grants.json: %v", err)
	}
	return grants
}

func file(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(os.Getenv("E2E_WORK"), name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestGatewayBootstrap(t *testing.T) {
	name := cluster(t)
	raw := cli(t, "kubectl", "get", "service/cilium-gateway-protected", "-o", "jsonpath={.spec}")
	var spec struct {
		AllocateLoadBalancerNodePorts *bool
		Ports                         []struct {
			Protocol string
			Port     int
			NodePort int
		}
	}
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		t.Fatalf("invalid protected Service spec: %v", err)
	}
	if spec.AllocateLoadBalancerNodePorts == nil || *spec.AllocateLoadBalancerNodePorts {
		t.Fatal("protected Service must explicitly set allocateLoadBalancerNodePorts to false")
	}
	if len(spec.Ports) == 0 {
		t.Fatal("protected Service has no ports")
	}
	for _, port := range spec.Ports {
		if port.NodePort != 0 {
			t.Fatalf("protected Service exposes %s/%d on NodePort %d", port.Protocol, port.Port, port.NodePort)
		}
	}

	for _, client := range []string{name + "-a", name + "-b"} {
		fixture(t, client, "https", "public.test", clientIP(t, client))
		fixture(t, client, "drop", "192.0.2.11")
		fixture(t, client, "udp-drop", "192.0.2.11")
	}
}

func TestGatewayGrants(t *testing.T) {
	name := cluster(t)
	a, b := name+"-a", name+"-b"
	ip := clientIP(t, a)
	const vip = "192.0.2.11"
	for _, client := range []string{a, b} {
		fixture(t, client, "https", "public.test", clientIP(t, client))
		fixture(t, client, "await-drop", vip)
		fixture(t, client, "await-udp-drop", vip)
	}
	patch := func(state string) {
		t.Helper()
		data, err := json.Marshal(map[string]any{"data": map[string]string{"grants.json": state}})
		if err != nil {
			t.Fatal(err)
		}
		cli(t, "kubectl", "patch", "configmap", "knock-grants", "--type=merge", "-p", string(data))
	}
	grant, err := json.Marshal(map[string]any{ip: map[string]any{"fixture": map[string]any{"expiresAt": time.Now().UTC().Add(14 * 24 * time.Hour), "duration": "2w"}}})
	if err != nil {
		t.Fatal(err)
	}
	waitRange := func(cidr string) {
		t.Helper()
		cli(t, "kubectl", "wait", "service/cilium-gateway-protected", "--for=jsonpath={.spec.loadBalancerSourceRanges[0]}="+cidr, "--timeout=60s")
	}
	patch(string(grant))
	waitRange(ip + "/32")
	fixture(t, a, "https", "protected.test", ip)
	fixture(t, a, "udp-echo", vip)
	fixture(t, b, "udp-drop", vip)
	fixture(t, b, "drop", vip)
	fixture(t, a, "https", "public.test", ip)
	fixture(t, b, "https", "public.test", clientIP(t, b))

	const owner = "knock-controller.jacobeatsspam.github.io/source-ranges-owner"
	annotate := func(value string) {
		cli(t, "kubectl", "annotate", "ciliumgatewayclassconfig/protected", owner+"="+value, "--overwrite")
	}
	annotate("other")
	cli(t, "kubectl", "rollout", "restart", "deployment/knock-controller")
	cli(t, "kubectl", "rollout", "status", "deployment/knock-controller", "--timeout=3m")
	fixture(t, a, "https", "protected.test", ip)
	fixture(t, b, "drop", vip)
	cmd := exec.Command("kubectl", "exec", "-i", "udp-echo", "--", "fixture", "outage", ip, os.Getenv("E2E_NODE_IP"))
	cmd.Stdin = bytes.NewReader(file(t, "knock.secret"))
	t.Log(output(t, cmd))
	if _, exists := grantStore(t)[ip]; exists {
		t.Fatal("revocation was not saved during publication outage")
	}
	ranges := cli(t, "kubectl", "get", "ciliumgatewayclassconfig", "protected", "-o", "jsonpath={.spec.service.loadBalancerSourceRanges[*]}")
	if !strings.Contains(" "+ranges+" ", " "+ip+"/32 ") {
		t.Fatal("expected published grant during outage")
	}
	annotate("protected")
	waitRange("255.255.255.255/32")
	fixture(t, a, "await-drop", vip)
	fixture(t, a, "await-udp-drop", vip)
	fixture(t, a, "drop", vip)
	fixture(t, a, "https", "public.test", ip)

	route := func(via string) { cli(t, "docker", "exec", a, "ip", "route", "replace", "192.0.2.10/31", "via", via) }
	route(clientIP(t, name+"-worker"))
	fixture(t, a, "https", "public.test", ip)
	fixture(t, a, "drop", vip)
	patch(string(grant))
	fixture(t, a, "https", "protected.test", ip)
	patch("{}")
	fixture(t, a, "await-drop", vip)
	fixture(t, a, "https", "public.test", ip)
	route(os.Getenv("E2E_NODE_IP"))
	fixture(t, a, "await-drop", vip)
	fixture(t, a, "https", "public.test", ip)
	if _, exists := grantStore(t)[ip]; exists {
		t.Fatal("deleted grant reappeared")
	}
}
