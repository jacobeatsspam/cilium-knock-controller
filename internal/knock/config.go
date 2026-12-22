package knock

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"cilium-knock-controller/internal/grants"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Treat an explicit default HTTPS port like the implicit one.
func normalizedHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ":443")
}

func validDNSName(name string) bool {
	if len(validation.IsDNS1123Subdomain(name)) > 0 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(validation.IsDNS1123Label(label)) > 0 {
			return false
		}
	}
	return true
}

func redirectTargets(raw string) (map[string]string, error) {
	targets := make(map[string]string)
	if raw == "" {
		return targets, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return nil, fmt.Errorf("KNOCK_REDIRECT_URLS must be a JSON object")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("KNOCK_REDIRECT_URLS: %w", err)
		}
		host := strings.ToLower(key.(string))
		if !validDNSName(host) || targets[host] != "" {
			return nil, fmt.Errorf("invalid or duplicate knock redirect hostname %q", host)
		}
		var target string
		if err := dec.Decode(&target); err != nil || !validTarget(target) {
			return nil, fmt.Errorf("knock redirect for %q must be an absolute HTTPS URL", host)
		}
		targets[host] = target
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("KNOCK_REDIRECT_URLS: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data in KNOCK_REDIRECT_URLS")
	}
	return targets, nil
}

func validTarget(raw string) bool {
	// Browsers interpret a backslash as a path separator in HTTPS URLs.
	if strings.ContainsRune(raw, '\\') || strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Opaque != "" {
		return false
	}
	name := u.Hostname()
	ip, ipErr := netip.ParseAddr(name)
	if !(validDNSName(strings.ToLower(name)) || (ipErr == nil && ip.Zone() == "")) {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		return err == nil && n > 0 && strings.EqualFold(u.Host, net.JoinHostPort(name, port))
	}
	if ip.Is6() {
		return u.Host == "["+name+"]"
	}
	return u.Host == name
}

func durationChoices(raw string, now time.Time) ([]grants.Duration, error) {
	if raw == "" {
		return nil, nil
	}
	var choices []grants.Duration
	seen := make(map[grants.Duration]bool)
	for _, value := range strings.Split(raw, ",") {
		d, err := grants.ParseDuration(value)
		if err == nil {
			_, err = d.Expiry(now)
		}
		if err != nil {
			return nil, fmt.Errorf("KNOCK_GRANT_DURATIONS: %w", err)
		}
		if seen[d] {
			return nil, fmt.Errorf("duplicate grant duration %q", value)
		}
		choices = append(choices, d)
		seen[d] = true
	}
	return choices, nil
}
