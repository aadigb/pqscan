// Package safety decides whether a hostname is safe to dial.
//
// pqscan only connects to public names on port 443. It refuses raw IPs,
// localhost, internal suffixes, and any DNS answer that includes a
// non-public address. The dial itself is pinned to an address that already
// passed that check, so a DNS rebinding answer cannot swap in a private IP
// between the lookup and the handshake.
package safety

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

const publicOnly = "pqscan only checks public hostnames"

var (
	ErrPublicOnly = errors.New(publicOnly)
	ErrNotFound   = errors.New("No DNS record for that name.")
	ErrBadName    = errors.New("That doesn't look like a hostname.")
	ErrPort       = errors.New("pqscan only checks port 443.")
)

// Resolver is the subset of net.Resolver the checker uses. Tests stub it.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Normalize turns a pasted hostname or URL into a lowercase DNS name.
// It does not resolve anything.
func Normalize(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(raw) > 2048 {
		return "", ErrBadName
	}
	if strings.ContainsAny(s, " \t\r\n") || strings.ContainsRune(s, 0) {
		return "", ErrBadName
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "://") || strings.Contains(s, "/") || strings.Contains(s, "?") || strings.Contains(s, "@") || strings.Contains(s, "\\") || strings.Contains(s, "#") {
		parsed := s
		if !strings.Contains(lower, "://") {
			parsed = "https://" + s
		}
		u, err := url.Parse(parsed)
		if err != nil || u.Hostname() == "" {
			return "", ErrBadName
		}
		if u.User != nil {
			return "", ErrPublicOnly
		}
		if u.Port() != "" && u.Port() != "443" {
			return "", ErrPort
		}
		// A pasted URL is the hostname people meant. The path is not part of the TLS check.
		s = u.Hostname()
	}
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if h, p, err := net.SplitHostPort(s); err == nil {
		if p != "443" {
			return "", ErrPort
		}
		s = h
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return "", ErrBadName
	}
	if net.ParseIP(s) != nil {
		return "", ErrPublicOnly
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil || ascii == "" {
		return "", ErrBadName
	}
	s = strings.TrimSuffix(strings.ToLower(ascii), ".")
	if !validDNS(s) || blockedName(s) {
		return "", ErrPublicOnly
	}
	return s, nil
}

func validDNS(host string) bool {
	if strings.Contains(host, "..") || !strings.Contains(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func blockedName(host string) bool {
	switch host {
	case "localhost", "localhost.localdomain", "metadata.google.internal", "metadata.goog":
		return true
	}
	suffixes := []string{
		".local", ".localhost", ".localdomain", ".internal", ".intranet",
		".lan", ".home", ".corp", ".home.arpa", ".alt", ".arpa",
	}
	for _, suf := range suffixes {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	for _, label := range strings.Split(host, ".") {
		switch label {
		case "localhost", "localdomain", "internal", "intranet", "metadata":
			return true
		}
	}
	return false
}

var (
	cgnat        = mustCIDR("100.64.0.0/10")
	doc1         = mustCIDR("192.0.2.0/24")
	doc2         = mustCIDR("198.51.100.0/24")
	doc3         = mustCIDR("203.0.113.0/24")
	bench        = mustCIDR("198.18.0.0/15")
	thisNet      = mustCIDR("0.0.0.0/8")
	ietfSpecial  = mustCIDR("192.0.0.0/24")
	reserved     = mustCIDR("240.0.0.0/4")
	broadcast    = mustCIDR("255.255.255.255/32")
	v6doc        = mustCIDR("2001:db8::/32")
	v6discard    = mustCIDR("100::/64")
	v4mappedMask = net.CIDRMask(96, 128)
	v4mappedNet  = &net.IPNet{IP: net.IPv6zero, Mask: v4mappedMask}
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// IsPublic reports whether ip is a globally routable unicast address.
func IsPublic(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	} else if ip.To16() != nil && v4mappedNet.Contains(ip) {
		ip = ip[12:]
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, n := range []*net.IPNet{cgnat, doc1, doc2, doc3, bench, thisNet, ietfSpecial, reserved, broadcast, v6doc, v6discard} {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// Resolve returns the public addresses for host.
// If any answer is not public, it refuses the name instead of dialing the
// public one. That closes the mixed-record and rebinding case at lookup time.
// The caller must still dial the returned IP, not the name.
func Resolve(ctx context.Context, r Resolver, host string) ([]net.IP, error) {
	if r == nil {
		r = net.DefaultResolver
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, ErrNotFound
		}
		return nil, ErrNotFound
	}
	if len(addrs) == 0 {
		return nil, ErrNotFound
	}
	var public []net.IP
	for _, a := range addrs {
		if !IsPublic(a.IP) {
			return nil, ErrPublicOnly
		}
		public = append(public, a.IP)
	}
	return public, nil
}

// Pin chooses one address to dial: the first IPv4, otherwise the first IPv6.
func Pin(ips []net.IP) net.IP {
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip
		}
	}
	if len(ips) == 0 {
		return nil
	}
	return ips[0]
}
