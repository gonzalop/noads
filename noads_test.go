package noads

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/gonzalop/noads/internal/trie"
	"github.com/miekg/dns"
)

func TestServeDNS(t *testing.T) {
	b := trie.NewBuilder()
	_ = b.Add("coredns.io.")
	tr := b.Build()

	na := &NoAds{verbose: true}
	setDownloaded(na, tr)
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
			if !a.A.Equal(net.IPv4zero) {
				t.Errorf("wrong IPv4 in answer; want %v, got %v", net.IPv4zero, a.A)
			}
			continue
		}
		a := ans.(*dns.AAAA)
		if !a.AAAA.Equal(net.IPv6zero) {
			t.Errorf("wrong IPv6 in answer; want %v, got %v", net.IPv6zero, a.AAAA)
		}
	}
}

func TestLoadDir(t *testing.T) {
	// Nonexistent dir fails.
	na := &NoAds{}
	na.FromDir("dir/does/not/exist")
	tr := downloaded(na)
	ok := tr != nil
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
	tr = downloaded(na)
	if len(tr.Nodes) != 4 { // dummy root + com + one + dos
		t.Errorf("unexpected number of elements loaded: %v", len(tr.Nodes))
	}
	os.WriteFile(filepath.Join(dir, "names2.txt"), []byte("tres.com.\ndos.com."), 0600)
	na.FromDir(dir)
	tr = downloaded(na)
	// dummy root + com + one + dos + tres = 5 nodes
	if len(tr.Nodes) != 5 {
		t.Errorf("unexpected number of elements loaded: %v", len(tr.Nodes))
	}
}

func TestServeDNSEmptyQuestion(t *testing.T) {
	na := &NoAds{}
	na.AddPlugin(test.NextHandler(dns.RcodeSuccess, nil))

	for _, req := range []*dns.Msg{
		nil,
		{},
		{Question: []dns.Question{}},
	} {
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		code, err := na.ServeDNS(context.Background(), rec, req)
		if err != nil {
			t.Errorf("expected no error for empty question, got: %v", err)
		}
		if code != dns.RcodeSuccess {
			t.Errorf("expected NextHandler code %d, got: %d", dns.RcodeSuccess, code)
		}
	}
}

func TestRegisterMetricsIdempotent(t *testing.T) {
	c1 := caddy.NewTestController("dns", "noads")
	c2 := caddy.NewTestController("dns", "noads")

	if err := registerMetrics(c1); err != nil {
		t.Fatalf("first registerMetrics failed: %v", err)
	}
	if err := registerMetrics(c2); err != nil {
		t.Fatalf("second registerMetrics failed: %v", err)
	}
}

func TestReloadIfChanged(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "names.txt")
	os.WriteFile(p, []byte("one.com.\n"), 0600)

	na := &NoAds{}
	na.FromDir(dir)
	first := downloaded(na)

	// Unchanged: the same trie stays loaded.
	if err := na.ReloadIfChanged(dir); err != nil {
		t.Fatal(err)
	}
	if downloaded(na) != first {
		t.Error("reloaded although nothing changed")
	}

	// Unrelated files are ignored.
	os.WriteFile(filepath.Join(dir, "notes.md"), []byte("x"), 0600)
	na.ReloadIfChanged(dir)
	if downloaded(na) != first {
		t.Error("reloaded after an unrelated file changed")
	}

	// Changed: new content is loaded.
	os.WriteFile(p, []byte("one.com.\ntwo.com.\n"), 0600)
	na.ReloadIfChanged(dir)
	if !na.isBlocked("two.com.") {
		t.Error("expected two.com to be blocked after change")
	}
}

func TestReloadRetriesUnreadableBin(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read files with mode 0")
	}
	b := trie.NewBuilder()
	b.Add("ads.example.com")
	var buf bytes.Buffer
	if _, err := b.Build().WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "baddomains.bin")
	os.WriteFile(p, buf.Bytes(), 0)

	na := &NoAds{}
	na.FromDir(dir)
	if na.isBlocked("ads.example.com.") {
		t.Fatal("unreadable file should not have loaded")
	}

	// chmod doesn't change size or mtime, so only the retry can pick it up.
	os.Chmod(p, 0644)
	na.ReloadIfChanged(dir)
	if !na.isBlocked("ads.example.com.") {
		t.Error("expected reload to retry after a failed read")
	}
}

// A reload that cannot read baddomains.bin keeps the lists already loaded
// instead of replacing them with the (usually missing) text files.
func TestReloadBadBinKeepsLoadedLists(t *testing.T) {
	b := trie.NewBuilder()
	b.Add("ads.example.com")
	var buf bytes.Buffer
	if _, err := b.Build().WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "baddomains.bin")
	os.WriteFile(p, buf.Bytes(), 0644)
	na := &NoAds{}
	na.FromDir(dir)

	for _, bad := range []string{"garbage", ""} {
		os.WriteFile(p, []byte(bad), 0644)
		na.ReloadIfChanged(dir)
		if !na.isBlocked("ads.example.com.") {
			t.Errorf("bin %q: lost the loaded lists", bad)
		}
	}

	os.WriteFile(p, buf.Bytes(), 0644) // a good file again loads as usual
	na.ReloadIfChanged(dir)
	if !na.isBlocked("ads.example.com.") {
		t.Error("good bin did not load")
	}
}

// setDownloaded and downloaded set and read the downloaded lists' trie.
func setDownloaded(na *NoAds, tr *trie.Trie) {
	na.src.init()
	na.src.downloaded.tr.Store(tr)
}

func downloaded(na *NoAds) *trie.Trie {
	na.src.init()
	return na.src.downloaded.tr.Load()
}
