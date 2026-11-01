package noads

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestIsPrivateIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.168.1.1", true},
		{"169.254.1.1", true}, // link-local
		{"0.0.0.0", true},     // unspecified
		{"::1", true},         // ipv6 loopback
		{"::", true},          // ipv6 unspecified
		{"fe80::1", true},     // ipv6 link-local
		{"fc00::1", true},     // ipv6 ULA
		{"fd00::1", true},     // ipv6 ULA

		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"93.184.216.34", false},
		{"2606:4700:4700::1111", false},
	}

	for _, tt := range tests {
		ip := netip.MustParseAddr(tt.ip)
		if got := isPrivateIP(ip); got != tt.want {
			t.Errorf("isPrivateIP(%q) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

func TestFilterRebind(t *testing.T) {
	m := &dns.Msg{}
	m.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA}, A: net.ParseIP("93.184.216.34")},
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA}, A: net.ParseIP("192.168.1.1")},
		&dns.AAAA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeAAAA}, AAAA: net.ParseIP("::1")},
		&dns.AAAA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeAAAA}, AAAA: net.ParseIP("2606:4700:4700::1111")},
	}

	stripped := filterRebind(m)
	if !stripped {
		t.Fatal("expected filterRebind to return true")
	}
	if len(m.Answer) != 2 {
		t.Fatalf("expected 2 remaining answers, got %d", len(m.Answer))
	}
	if m.Answer[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Errorf("first answer = %v, want public IPv4", m.Answer[0])
	}
	if m.Answer[1].(*dns.AAAA).AAAA.String() != "2606:4700:4700::1111" {
		t.Errorf("second answer = %v, want public IPv6", m.Answer[1])
	}

	// No private IPs
	if filterRebind(m) {
		t.Error("expected filterRebind to return false when no private IPs present")
	}
}

func TestIsLocalDomain(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"localhost", true},
		{"localhost.", true},
		{"router", true},
		{"mybox.", true},
		{"printer.local.", true},
		{"server.lan.", true},
		{"nas.home.", true},
		{"nas.home.arpa.", true},
		{"service.internal.", true},
		{"host.intranet.", true},
		{"machine.corp.", true},
		{"1.168.192.in-addr.arpa.", true},
		{"1.0.0.0.ip6.arpa.", true},

		{"example.com.", false},
		{"google.com.", false},
		{"attacker.net.", false},
		{"lan.example.com.", false},
		{"", false},
	}

	for _, tt := range tests {
		if got := isLocalDomain(tt.name); got != tt.want {
			t.Errorf("isLocalDomain(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}
