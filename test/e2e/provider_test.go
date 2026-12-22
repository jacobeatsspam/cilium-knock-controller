package e2e

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestProvider(t *testing.T) {
	name := cluster(t)
	provider, flow := os.Getenv("E2E_PROVIDER"), os.Getenv("E2E_FLOW")
	if provider == "" || flow == "" {
		t.Skip("requires provider fixtures")
	}
	client := name + "-" + flow + "-" + provider + "-client"
	control := name + "-" + flow + "-" + provider + "-control"
	ip := clientIP(t, client)
	controlIP := clientIP(t, control)
	browser := func(container, addr, mode string) {
		t.Helper()
		args := []string{"exec", "-e", "E2E_BROWSER_MODE=" + mode, "-e", "E2E_CLIENT_IP=" + addr, "-e", "E2E_FLOW", "-e", "E2E_PROVIDER", "-e", "E2E_FORM_TARGET"}
		var password string
		switch mode {
		case "initial", "form":
			password = provider + ".password"
		case "denied":
			password = provider + ".denied.password"
		}
		if password != "" {
			args = append(args, "-e", "E2E_USER_PASSWORD")
		}
		cmd := exec.Command("docker", append(args, container, "browser.test", "-test.v", "-test.run=^TestKnock$")...)
		cmd.Env = os.Environ()
		if password != "" {
			cmd.Env = append(cmd.Env, "E2E_USER_PASSWORD="+strings.TrimSpace(string(file(t, password))))
		}
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s %s browser: %v", provider, mode, err)
		}
	}
	access := func(container, mode string) {
		t.Helper()
		for _, host := range []string{"app-authentik.test", "app-kanidm.test"} {
			fixture(t, container, mode, host)
		}
	}
	expiry := func() time.Time {
		t.Helper()
		owners := grantStore(t)[ip]
		if len(owners) != 1 {
			t.Fatalf("expected one grant for %s, found %d", ip, len(owners))
		}
		for _, g := range owners {
			return g.ExpiresAt
		}
		return time.Time{}
	}
	access(client, "drop")
	access(control, "drop")
	mode, days := "initial", 14
	if flow == "form" {
		mode, days = "form", 3
	}
	browser(client, ip, mode)
	initial := expiry()
	access(client, "admitted")
	// Give the controller a reconciliation interval to expose an accidental renewal.
	time.Sleep(10 * time.Second)
	if !expiry().Equal(initial) {
		t.Fatal("protected traffic renewed the grant")
	}
	start := time.Now()
	browser(client, ip, "return")
	renewed := expiry()
	lifetime := time.Duration(days) * 24 * time.Hour
	if !renewed.After(initial) || renewed.Before(start.Add(lifetime-5*time.Second)) || renewed.After(time.Now().Add(lifetime+5*time.Second)) {
		t.Fatalf("returning knock did not renew the %d-day grant", days)
	}
	browser(control, controlIP, "denied")
	if _, ok := grantStore(t)[controlIP]; ok {
		t.Fatal("denied client has a stored grant")
	}
	access(control, "drop")
	browser(client, ip, "revoke")
	access(client, "await-drop")
}
