package noads

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

func TestParseCustomHosts(t *testing.T) {
	input := `
# Router and server
192.168.1.1 router.lan router.local
192.168.1.100 nas.lan
2001:db8::1 ipv6.lan
`
	ch, err := parseCustomHosts(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.v4["router.lan."]) != 1 || ch.v4["router.lan."][0].String() != "192.168.1.1" {
		t.Fatalf("unexpected v4 for router.lan: %v", ch.v4["router.lan."])
	}
	if len(ch.v4["router.local."]) != 1 {
		t.Fatalf("unexpected v4 for router.local: %v", ch.v4["router.local."])
	}
	if len(ch.v6["ipv6.lan."]) != 1 || ch.v6["ipv6.lan."][0].String() != "2001:db8::1" {
		t.Fatalf("unexpected v6 for ipv6.lan: %v", ch.v6["ipv6.lan."])
	}
	if !ch.names["nas.lan."] {
		t.Fatal("nas.lan. not in names")
	}
}

func TestLookupCustom(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, customHostsFile), []byte("192.168.1.1 router.lan\n"), 0o644)
	na := newTestNoAds(t, dir)
	if err := na.loadCustomHosts(dir); err != nil {
		t.Fatal(err)
	}

	// Existing A record
	rrs, exists := na.lookupCustom("router.lan.", dns.TypeA, dns.ClassINET)
	if !exists || len(rrs) != 1 {
		t.Fatalf("expected 1 A record, got exists=%v, rrs=%v", exists, rrs)
	}
	if a, ok := rrs[0].(*dns.A); !ok || !a.A.Equal(net.ParseIP("192.168.1.1")) {
		t.Fatalf("unexpected answer: %v", rrs[0])
	}

	// Name exists, but no AAAA record (NODATA)
	rrs, exists = na.lookupCustom("router.lan.", dns.TypeAAAA, dns.ClassINET)
	if !exists || len(rrs) != 0 {
		t.Fatalf("expected exists=true with 0 answers (NODATA), got exists=%v, rrs=%v", exists, rrs)
	}

	// Unknown name
	rrs, exists = na.lookupCustom("unknown.lan.", dns.TypeA, dns.ClassINET)
	if exists || len(rrs) != 0 {
		t.Fatalf("expected exists=false, got exists=%v, rrs=%v", exists, rrs)
	}

	// Non-IN query class is ignored even for known names
	rrs, exists = na.lookupCustom("router.lan.", dns.TypeA, dns.ClassCHAOS)
	if exists || len(rrs) != 0 {
		t.Fatalf("expected exists=false for ClassCHAOS, got exists=%v, rrs=%v", exists, rrs)
	}

	// Explicit ttl 0 is honored
	na.ttl = 0
	rrs, exists = na.lookupCustom("router.lan.", dns.TypeA, dns.ClassINET)
	if !exists || len(rrs) != 1 || rrs[0].Header().Ttl != 0 {
		t.Fatalf("expected TTL 0, got exists=%v rrs=%v", exists, rrs)
	}
}

func TestServeDNSCustomHosts(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, customHostsFile), []byte("10.0.0.1 gateway.local\n"), 0o644)
	na := newTestNoAds(t, dir)
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))
	if err := na.loadCustomHosts(dir); err != nil {
		t.Fatal(err)
	}

	req := &dns.Msg{}
	req.SetQuestion("gateway.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	code, err := na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("code %d, err %v", code, err)
	}
	if len(rec.Msg.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %v", rec.Msg.Answer)
	}
	if a, ok := rec.Msg.Answer[0].(*dns.A); !ok || !a.A.Equal(net.ParseIP("10.0.0.1")) {
		t.Fatalf("expected 10.0.0.1, got %v", rec.Msg.Answer[0])
	}
}
