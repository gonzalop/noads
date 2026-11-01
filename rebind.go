package noads

import (
	"net/netip"

	"github.com/miekg/dns"
)

// isPrivateIP reports whether ip is a private, loopback, or link-local address.
func isPrivateIP(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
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
