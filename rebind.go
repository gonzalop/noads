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

var localSuffixes = [...]string{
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
	// Most answers have nothing to strip, so the filtered copy is only
	// made at the first private address; res.Answer is left untouched.
	var filtered []dns.RR
	for i, rr := range res.Answer {
		if isPrivateRR(rr) {
			if filtered == nil {
				filtered = make([]dns.RR, i, len(res.Answer))
				copy(filtered, res.Answer[:i])
			}
			continue
		}
		if filtered != nil {
			filtered = append(filtered, rr)
		}
	}
	if filtered == nil {
		return false
	}
	res.Answer = filtered
	return true
}

// isPrivateRR reports whether rr is an A or AAAA record for a private address.
func isPrivateRR(rr dns.RR) bool {
	var ip netip.Addr
	var ok bool
	switch a := rr.(type) {
	case *dns.A:
		ip, ok = netip.AddrFromSlice(a.A)
	case *dns.AAAA:
		ip, ok = netip.AddrFromSlice(a.AAAA)
	}
	return ok && isPrivateIP(ip)
}
