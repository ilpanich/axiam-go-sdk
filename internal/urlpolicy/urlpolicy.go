// Package urlpolicy is the CONTRACT.md §6 (contract 1.77) rule for every HTTP
// and gRPC address the SDK sends a request to: https, or http on a loopback
// host. There is no option that accepts anything else.
package urlpolicy

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

var errNotHTTPS = errors.New("must be an https URL with a host; http is accepted only for localhost, 127.0.0.0/8 and [::1] (CONTRACT.md §6)")

// Check refuses raw unless it parses, names a host and is https, or http on a
// loopback host. The error never repeats raw, which may carry a secret.
func Check(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return errNotHTTPS
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if Loopback(u.Hostname()) {
			return nil
		}
	}
	return errNotHTTPS
}

// Loopback reports whether host, unbracketed as url.URL.Hostname returns it, is
// "localhost", an IPv4 address in 127.0.0.0/8, or ::1.
func Loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr == netip.IPv6Loopback() || (addr.Is4() && addr.IsLoopback())
}
