package noads

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/gonzalop/noads/trie"
	"github.com/miekg/dns"
)

func TestServeDNS(t *testing.T) {
	b := trie.NewBuilder()
	_ = b.Add("coredns.io.")
	tr := b.Build()

	na := &NoAds{verbose: true}
	na.blocked.Store(tr)
	na.AddPlugin(test.NextHandler(0, nil))

	tests := []struct {
		name     string
		qtype    uint16
		wantCode int
		blocked  bool
	}{
		{name: "www.coredns.io.", qtype: dns.TypeA},
		{name: "www.coredns.io.", qtype: dns.TypeAAAA},
		{name: "www.coredns.io.", qtype: dns.TypeMX},
		{name: "www.coredns.io.", qtype: dns.TypeCNAME},
		{name: "coredns.io.", qtype: dns.TypeA, blocked: true},
		{name: "coredns.io.", qtype: dns.TypeAAAA, blocked: true},
		{name: "coredns.io.", qtype: dns.TypeMX, wantCode: dns.RcodeRefused},
		{name: "coredns.io.", qtype: dns.TypeCNAME, wantCode: dns.RcodeRefused},
	}

	ctx := context.TODO()

	for _, tc := range tests {
		req := &dns.Msg{}
		req.SetQuestion(tc.name, tc.qtype)

		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		code, err := na.ServeDNS(ctx, rec, req)
		if err != nil {
			t.Errorf("Test %q %v: %v", tc.name, tc.qtype, err)
		}

		if code != tc.wantCode {
			t.Errorf("Test %q %v: expected status code %v, but got %v", tc.name, tc.qtype,
				dns.RcodeToString[tc.wantCode], dns.RcodeToString[code])

		}
		if !tc.blocked {
			continue
		}
		if len(rec.Msg.Answer) != 1 {
			t.Errorf("blocked %v %v should have 1 answer", tc.name, tc.qtype)
			continue
		}
		ans := rec.Msg.Answer[0]
		if tc.name != ans.Header().Name {
			t.Errorf("wrong name in answer; want %q, got %q", tc.name, ans.Header().Name)
		}
		if tc.qtype == dns.TypeA {
			a := ans.(*dns.A)
			if bytes.Compare(a.A, net.IPv4zero) != 0 {
				t.Errorf("wrong IPv4 in answer; want %v, got %v", net.IPv4zero, a.A)
			}
			continue
		}
		a := ans.(*dns.AAAA)
		if bytes.Compare(a.AAAA, net.IPv6zero) != 0 {
			t.Errorf("wrong IPv6 in answer; want %v, got %v", net.IPv6zero, a.AAAA)
		}
	}
}

func TestLoadDir(t *testing.T) {
	// Nonexistent dir fails.
	na := &NoAds{}
	na.FromDir("dir/does/not/exist")
	tr, ok := na.blocked.Load().(*trie.Trie)
	if !ok || (tr != nil && len(tr.Nodes) > 1) { // 1 node is dummy root
		t.Error("unexpected elements loaded")
	}
	// New dir
	dir, err := os.MkdirTemp("", "noads")
	if err != nil {
		t.Fatalf("error creating temp dir: %v", err)
	}
	defer os.RemoveAll(dir)

	os.WriteFile(filepath.Join(dir, "notatxtfile"), []byte("stringinnotatxtfile"), 0600)
	os.WriteFile(filepath.Join(dir, "names.txt"), []byte("one.com.\ndos.com.\n"), 0600)
	os.WriteFile(filepath.Join(dir, "unreadable-ignored.txt"), []byte("cinco.com.\nseis.com."), 0)
	na.FromDir(dir)
	tr = na.blocked.Load().(*trie.Trie)
	if len(tr.Nodes) != 4 { // dummy root + com + one + dos
		t.Errorf("unexpected number of elements loaded: %v", len(tr.Nodes))
	}
	os.WriteFile(filepath.Join(dir, "names2.txt"), []byte("tres.com.\ndos.com."), 0600)
	na.FromDir(dir)
	tr = na.blocked.Load().(*trie.Trie)
	// dummy root + com + one + dos + tres = 5 nodes
	if len(tr.Nodes) != 5 {
		t.Errorf("unexpected number of elements loaded: %v", len(tr.Nodes))
	}
}
