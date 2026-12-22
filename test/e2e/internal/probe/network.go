// Package probe checks traffic from inside the external client's network namespace.
package probe

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

func Until(wait time.Duration, check func() error) error {
	deadline := time.Now().Add(wait)
	for {
		err := check()
		if err == nil || time.Now().After(deadline) {
			return err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// Each attempt opens a fresh connection. SSL_CERT_FILE names the fixture CA.
var client = &http.Client{
	Timeout:       5 * time.Second,
	Transport:     &http.Transport{DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func HTTPS(host, path, want string) error {
	return Until(time.Minute, func() error {
		resp, err := client.Get("https://" + host + path)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if path != "/" {
			_, err = redirect(resp, want)
			return err
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if resp.StatusCode != 200 || strings.TrimSpace(string(body)) != host+" "+want {
			return fmt.Errorf("%s: unexpected HTTP %d or observed client IP", host, resp.StatusCode)
		}
		return nil
	})
}

func redirect(resp *http.Response, host string) (*url.URL, error) {
	u, err := resp.Location()
	switch resp.StatusCode {
	case 302, 303, 307:
		if err == nil && u.Scheme == "https" && u.Host == host {
			return u, nil
		}
	}
	return nil, fmt.Errorf("expected %s to redirect to %s, got HTTP %d", resp.Request.URL.Host, host, resp.StatusCode)
}

func Admitted(host string) error {
	return Until(30*time.Second, func() error {
		next := "https://" + host + "/"
		for range 3 {
			resp, err := client.Get(next)
			if err != nil {
				// Redirect query strings may contain OIDC state.
				return fmt.Errorf("%s: HTTPS request failed (%T)", host, err)
			}
			resp.Body.Close()
			issuer := strings.Replace(host, "app-", "idp-", 1)
			if _, err := redirect(resp, issuer); err == nil {
				return nil
			}
			u, err := redirect(resp, host)
			if err != nil || !strings.HasPrefix(u.Path, "/oauth2/") {
				return fmt.Errorf("%s did not redirect to %s (HTTP %d)", host, issuer, resp.StatusCode)
			}
			next = u.String()
		}
		return fmt.Errorf("too many redirects at %s", host)
	})
}

func Drop(host string, wait time.Duration) error {
	addr, err := net.ResolveTCPAddr("tcp4", net.JoinHostPort(host, "443"))
	if err != nil {
		return err
	}
	deadline := time.Now().Add(wait)
	for {
		conn, err := net.DialTimeout("tcp4", addr.String(), 3*time.Second)
		if os.IsTimeout(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("expected a silent drop: %w", err)
		}
		conn.Close()
		if time.Now().After(deadline) {
			return fmt.Errorf("unexpected TCP handshake at %s", addr)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func UDP(host string, echo bool, wait time.Duration) error {
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, "9000"))
	if err != nil {
		return err
	}
	message := []byte("knock-e2e")
	deadline := time.Now().Add(wait)
	for {
		conn, err := net.DialUDP("udp4", nil, addr)
		if err != nil {
			return err
		}
		err = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if err == nil {
			_, err = conn.Write(message)
		}
		if err != nil {
			conn.Close()
			return err
		}
		var buf [1024]byte
		n, err := conn.Read(buf[:])
		conn.Close()
		switch {
		case err == nil && !bytes.Equal(buf[:n], message):
			return fmt.Errorf("unexpected UDP payload from %s", addr)
		case err == nil && echo, os.IsTimeout(err) && !echo:
			return nil
		case err != nil && !os.IsTimeout(err) && !(echo && errors.Is(err, syscall.ECONNREFUSED)):
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("incorrect UDP access at %s (expected echo=%t)", addr, echo)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
