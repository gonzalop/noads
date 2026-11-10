package noads

import (
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

// isPrivateIP reports whether ip is a private, loopback, or link-local address.
func isPrivateIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

// isLocalDomain reports whether name is a local/private hostname or local TLD.
func isLocalDomain(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return false
	}
	// Single label names (e.g. "localhost", "router", "printer")
	if !strings.Contains(name, ".") {
		return true
	}
	localSuffixes := []string{
		".local",
		".lan",
		".home",
		".home.arpa",
		".internal",
		".intranet",
		".corp",
		".in-addr.arpa",
		".ip6.arpa",
	}
	for _, suffix := range localSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// filterRebind removes private/loopback/link-local IP addresses from res.Answer.
// It returns true if any record was stripped.
func filterRebind(res *dns.Msg) bool {
	if res == nil || len(res.Answer) == 0 {
		return false
	}
	var stripped bool
	filtered := make([]dns.RR, 0, len(res.Answer))
	for _, rr := range res.Answer {
		switch a := rr.(type) {
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(a.A); ok && isPrivateIP(ip) {
				stripped = true
				continue
			}
		case *dns.AAAA:
			if ip, ok := netip.AddrFromSlice(a.AAAA); ok && isPrivateIP(ip) {
				stripped = true
				continue
			}
		}
		filtered = append(filtered, rr)
	}
	if stripped {
		res.Answer = filtered
	}
	return stripped
}
