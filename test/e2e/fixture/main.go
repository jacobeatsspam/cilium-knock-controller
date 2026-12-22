// The fixture runs inside kind pods and Docker clients, where the source IP matters.
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"cilium-knock-controller/test/e2e/internal/probe"
)

func serveUDP() error {
	conn, err := net.ListenPacket("udp4", ":9000")
	if err != nil {
		return err
	}
	defer conn.Close()
	var buf [1024]byte
	for {
		n, peer, err := conn.ReadFrom(buf[:])
		if err != nil {
			return err
		}
		if _, err := conn.WriteTo(buf[:n], peer); err != nil {
			return err
		}
	}
}

func revokeDuringOutage(clientIP, gatewayIP string) error {
	client := http.Client{Timeout: 30 * time.Second}
	base := "http://knock-controller:8080"
	resp, err := client.Get(base + "/readyz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		return fmt.Errorf("readyz: HTTP %d", resp.StatusCode)
	}
	secret, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, base+"/revoke", nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth("fixture", string(secret))
	req.Header.Set("X-Forwarded-For", clientIP+", "+gatewayIP)
	resp, err = client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("X-CSRF-Token") == "" {
		return fmt.Errorf("revocation form unavailable: HTTP %d", resp.StatusCode)
	}
	// This fixture acts as the trusted proxy behind an HTTPS origin.
	req = req.Clone(req.Context())
	req.Method, req.URL.Path = http.MethodDelete, "/"
	req.Header.Set("Origin", "https://"+req.Host)
	req.Header.Set("X-CSRF-Token", resp.Header.Get("X-CSRF-Token"))
	for _, cookie := range resp.Cookies() {
		req.AddCookie(cookie)
	}
	resp, err = client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 503 {
		return fmt.Errorf("pending revocation: HTTP %d", resp.StatusCode)
	}
	return nil
}

func unauthenticated(host string) error {
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var status int
	err := probe.Until(time.Minute, func() error {
		resp, err := client.Get("http://" + net.JoinHostPort(host, "30081") + "/")
		if err != nil {
			return err
		}
		resp.Body.Close()
		status = resp.StatusCode
		return nil
	})
	if err == nil && status != 401 && status != 403 {
		return fmt.Errorf("anonymous knock returned HTTP %d", status)
	}
	return err
}

func run(args []string) error {
	switch {
	case len(args) == 3 && args[0] == "https":
		return probe.HTTPS(args[1], "/", args[2])
	case len(args) == 3 && args[0] == "oauth":
		return probe.HTTPS(args[1], "/oauth2/start", args[2])
	case len(args) == 3 && args[0] == "outpost":
		return probe.HTTPS(args[1], "/outpost.goauthentik.io/start", args[2])
	case len(args) == 3 && args[0] == "outage":
		return revokeDuringOutage(args[1], args[2])
	case len(args) == 2 && args[0] == "anonymous":
		return unauthenticated(args[1])
	case len(args) == 2 && args[0] == "drop":
		return probe.Drop(args[1], 0)
	case len(args) == 2 && args[0] == "await-drop":
		return probe.Drop(args[1], 30*time.Second)
	case len(args) == 2 && args[0] == "udp-drop":
		return probe.UDP(args[1], false, 0)
	case len(args) == 2 && args[0] == "await-udp-drop":
		return probe.UDP(args[1], false, time.Minute)
	case len(args) == 2 && args[0] == "udp-echo":
		return probe.UDP(args[1], true, time.Minute)
	case len(args) == 2 && args[0] == "admitted":
		return probe.Admitted(args[1])
	case len(args) == 1 && args[0] == "serve-udp":
		return serveUDP()
	case len(args) == 1 && args[0] == "provision-authentik":
		return provisionAuthentik()
	default:
		return errors.New("invalid fixture command")
	}
}

func main() {
	log.SetFlags(0)
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
	fmt.Println("PASS", strings.Join(os.Args[1:], " "))
}
