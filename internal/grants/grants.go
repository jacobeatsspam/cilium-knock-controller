// Package grants models access for individual source IP addresses.
package grants

import (
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrPermanent = errors.New("address is permanently allowed")
var ErrWriteMismatch = errors.New("Kubernetes write response differs from requested state")

const DefaultLifetime = 14 * 24 * time.Hour

func ValidOwner(user string) bool {
	return strings.TrimSpace(user) != "" && utf8.ValidString(user)
}

// Entries maps a user's source addresses to their grant expiries.
type Entries map[netip.Addr]time.Time
