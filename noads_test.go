package noads

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/gonzalop/noads/internal/trie"
	"github.com/miekg/dns"
)

func TestServeDNS(t *testing.T) {
	b := trie.NewBuilder()
	_ = b.Add("coredns.io.")
	tr := b.Build()

	na := &NoAds{verbose: true, ttl: defaultTTL}
	setDownloaded(na, tr)
	na.addPlugin(test.NextHandler(0, nil))

	tests := []struct {
		name     string
		qtype    uint16
		wantCode int
		blocked  bool
		nodata   bool // blocked with an empty answer
	}{
		{name: "www.coredns.io.", qtype: dns.TypeA},
		{name: "www.coredns.io.", qtype: dns.TypeAAAA},
		{name: "www.coredns.io.", qtype: dns.TypeMX},
		{name: "www.coredns.io.", qtype: dns.TypeCNAME},
		{name: "coredns.io.", qtype: dns.TypeA, blocked: true},
		{name: "coredns.io.", qtype: dns.TypeAAAA, blocked: true},
		{name: "coredns.io.", qtype: dns.TypeMX, nodata: true},
		{name: "coredns.io.", qtype: dns.TypeCNAME, nodata: true},
		{name: "coredns.io.", qtype: dns.TypeHTTPS, nodata: true},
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
		if tc.nodata && (rec.Msg == nil || rec.Msg.Rcode != dns.RcodeSuccess || len(rec.Msg.Answer) != 0) {
			t.Errorf("blocked %v %v: got %v, want NOERROR with no answer", tc.name, tc.qtype, rec.Msg)
		}
		if !tc.blocked {
			continue
		}
		if len(rec.Msg.Answer) != 1 {
			t.Errorf("blocked %v %v should have 1 answer", tc.name, tc.qtype)
			continue
		}
		ans := rec.Msg.Answer[0]
		if ans.Header().Ttl != defaultTTL {
			t.Errorf("blocked %v %v: TTL %d, want %d", tc.name, tc.qtype, ans.Header().Ttl, defaultTTL)
		}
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

func TestServeDNSCustomTTL(t *testing.T) {
	b := trie.NewBuilder()
	_ = b.Add("coredns.io.")
	tr := b.Build()

	na := &NoAds{ttl: 300}
	setDownloaded(na, tr)

	req := &dns.Msg{}
	req.SetQuestion("coredns.io.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := na.ServeDNS(context.TODO(), rec, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != dns.RcodeSuccess {
		t.Fatalf("expected code %d, got %d", dns.RcodeSuccess, code)
	}
	if len(rec.Msg.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(rec.Msg.Answer))
	}
	if got := rec.Msg.Answer[0].Header().Ttl; got != 300 {
		t.Errorf("got TTL %d, want 300", got)
	}
}

func TestLoadDir(t *testing.T) {
	// Nonexistent dir fails.
	na := &NoAds{}
	na.FromDir("dir/does/not/exist")
	tr := downloaded(na)
	if tr == nil || tr.NodeCount() > 1 { // 1 node is dummy root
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
	if tr.NodeCount() != 4 { // dummy root + com + one + dos
		t.Errorf("unexpected number of elements loaded: %v", tr.NodeCount())
	}
	os.WriteFile(filepath.Join(dir, "names2.txt"), []byte("tres.com.\ndos.com."), 0600)
	na.FromDir(dir)
	tr = downloaded(na)
	// dummy root + com + one + dos + tres = 5 nodes
	if tr.NodeCount() != 5 {
		t.Errorf("unexpected number of elements loaded: %v", tr.NodeCount())
	}
}

func TestServeDNSEmptyQuestion(t *testing.T) {
	na := &NoAds{}
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))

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
	if err := registerMetrics(); err != nil {
		t.Fatalf("first registerMetrics failed: %v", err)
	}
	if err := registerMetrics(); err != nil {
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
	na.ReloadIfChanged(dir)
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

// A .txt file that cannot be read in full is retried on the next reload,
// as a named list is, instead of counting as loaded.
func TestReloadRetriesUnreadableTxt(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ads.txt")
	os.WriteFile(p, []byte(strings.Repeat("a", 70<<10)+"\n"), 0644)
	na := &NoAds{}
	na.FromDir(dir)
	if na.reg().stamp != "" {
		t.Fatal("a .txt file that could not be read counted as loaded")
	}
	os.WriteFile(p, []byte("ads.example.com\n"), 0644)
	na.ReloadIfChanged(dir)
	if !na.isBlocked("ads.example.com.") || na.reg().stamp == "" {
		t.Error("the fixed file was not loaded")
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
	na.reg().init()
	na.reg().downloaded.tr.Store(tr)
}

func downloaded(na *NoAds) *trie.Trie {
	na.reg().init()
	return na.reg().downloaded.tr.Load()
}

// cnameUpstream answers every query with a CNAME chain to target and an
// address record for it.
func cnameUpstream(target string) plugin.Handler {
	return plugin.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		q := r.Question[0]
		m := &dns.Msg{}
		m.SetReply(r)
		m.Answer = []dns.RR{
			test.CNAME(q.Name + " 300 IN CNAME mid.example."),
			test.CNAME("mid.example. 300 IN CNAME " + target),
			test.A(target + " 300 IN A 192.0.2.10"),
		}
		return dns.RcodeSuccess, w.WriteMsg(m)
	})
}

func TestServeDNSCNAME(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("*.tracker.example\n"), 0644)
	os.WriteFile(filepath.Join(dir, allowFile), []byte("ok.shop.example\nfine.tracker.example\n"), 0644)
	na := newTestNoAds(t, dir)
	na.recent = newRecentLog(10)

	tests := []struct {
		name, target string
		qtype        uint16
		blocked      bool
		nodata       bool // blocked with an empty answer
	}{
		{name: "metrics.shop.example.", target: "x.tracker.example.", qtype: dns.TypeA, blocked: true},
		{name: "metrics.shop.example.", target: "x.tracker.example.", qtype: dns.TypeHTTPS, nodata: true},
		{name: "www.shop.example.", target: "cdn.example.", qtype: dns.TypeA},
		{name: "ok.shop.example.", target: "x.tracker.example.", qtype: dns.TypeA},     // query name allowed
		{name: "img.shop.example.", target: "fine.tracker.example.", qtype: dns.TypeA}, // target allowed
	}
	for _, tc := range tests {
		na.addPlugin(cnameUpstream(tc.target))
		req := &dns.Msg{}
		req.SetQuestion(tc.name, tc.qtype)
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		code, err := na.ServeDNS(context.Background(), rec, req)
		if err != nil || code != dns.RcodeSuccess || rec.Msg.Rcode != dns.RcodeSuccess {
			t.Errorf("%s -> %s: code %d, msg rcode %d, err %v; want NOERROR", tc.name, tc.target, code, rec.Msg.Rcode, err)
			continue
		}
		if tc.nodata {
			if len(rec.Msg.Answer) != 0 {
				t.Errorf("%s -> %s: answer %v, want none", tc.name, tc.target, rec.Msg.Answer)
			}
			continue
		}
		a, ok := rec.Msg.Answer[len(rec.Msg.Answer)-1].(*dns.A)
		if !ok {
			t.Errorf("%s: last answer is %v, want A", tc.name, rec.Msg.Answer)
			continue
		}
		if got := a.A.Equal(net.IPv4zero); got != tc.blocked {
			t.Errorf("%s -> %s: blocked %v, want %v (%v)", tc.name, tc.target, got, tc.blocked, rec.Msg.Answer)
		}
		if tc.blocked && (len(rec.Msg.Answer) != 1 || a.Hdr.Name != tc.name) {
			t.Errorf("%s: blocked answer %v, want one A for the queried name", tc.name, rec.Msg.Answer)
		}
	}
	got, _, _ := na.recent.since(0)
	if len(got) != 2 || got[0].Via != "x.tracker.example." || got[0].Name != "metrics.shop.example." {
		t.Errorf("recent = %+v, want two entries via x.tracker.example.", got)
	}
}

func TestServeDNSSignalNames(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("mask.icloud.com\n"), 0644)
	os.WriteFile(filepath.Join(dir, allowFile), []byte("mask-h2.icloud.com\n"), 0644)
	na := newTestNoAds(t, dir)
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))

	tests := []struct {
		name string
		want int
	}{
		{"use-application-dns.net.", dns.RcodeNameError},
		{"Use-Application-DNS.net.", dns.RcodeNameError},
		{"mask.icloud.com.", dns.RcodeNameError},  // NXDOMAIN, not the blocked answer
		{"mask-h2.icloud.com.", dns.RcodeSuccess}, // allowed: passed on
		{"www.icloud.com.", dns.RcodeSuccess},
	}
	for _, tc := range tests {
		req := &dns.Msg{}
		req.SetQuestion(tc.name, dns.TypeA)
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		code, err := na.ServeDNS(context.Background(), rec, req)
		if err != nil || code != tc.want {
			t.Errorf("%s: code %d, err %v; want %d", tc.name, code, err, tc.want)
		}
		if tc.want == dns.RcodeNameError && (rec.Msg == nil || rec.Msg.Rcode != dns.RcodeNameError || len(rec.Msg.Answer) != 0) {
			t.Errorf("%s: got %v, want NXDOMAIN", tc.name, rec.Msg)
		}
	}

	req := &dns.Msg{}
	req.SetQuestion("use-application-dns.net.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	if code, err := (&NoAds{}).ServeDNS(context.Background(), rec, req); err != nil || code != dns.RcodeNameError {
		t.Errorf("zero NoAds: code %d, err %v; want %d", code, err, dns.RcodeNameError)
	}
}

func TestServeDNSSafeSearch(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))
	na.reg().safeSearch.Store(true)

	// Test flattened A record for apex
	req := &dns.Msg{}
	req.SetQuestion("youtube.com.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	code, err := na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("code %d, err %v", code, err)
	}
	if len(rec.Msg.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %v", rec.Msg.Answer)
	}
	a, ok := rec.Msg.Answer[0].(*dns.A)
	if !ok || a.A.String() != "216.239.38.120" {
		t.Fatalf("got answer %v, want 216.239.38.120", rec.Msg.Answer[0])
	}

	// Test CNAME query explicitly returns CNAME
	req = &dns.Msg{}
	req.SetQuestion("www.google.com.", dns.TypeCNAME)
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	code, err = na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("code %d, err %v", code, err)
	}
	if len(rec.Msg.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %v", rec.Msg.Answer)
	}
	cname, ok := rec.Msg.Answer[0].(*dns.CNAME)
	if !ok || cname.Target != "forcesafesearch.google.com." {
		t.Fatalf("got answer %v, want forcesafesearch.google.com.", rec.Msg.Answer[0])
	}

	na.reg().safeSearch.Store(false)
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	code, err = na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("code %d, err %v", code, err)
	}
	if rec.Msg != nil && len(rec.Msg.Answer) != 0 {
		t.Fatalf("expected 0 answers when forwarded, got %v", rec.Msg.Answer)
	}
}

func TestServeDNSRebindProtection(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	na.addPlugin(test.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		m := &dns.Msg{}
		m.SetReply(r)
		m.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.168.1.50")},
		}
		w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	}))

	// On by default: private IP stripped
	req := &dns.Msg{}
	req.SetQuestion("attacker.example.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	code, err := na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("code %d, err %v", code, err)
	}
	if len(rec.Msg.Answer) != 0 {
		t.Fatalf("expected private IP stripped by default, got %v", rec.Msg.Answer)
	}

	// Turned off: private IP passes through
	na.reg().rebindProtect.Store(false)
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	code, err = na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("code %d, err %v", code, err)
	}
	if len(rec.Msg.Answer) != 1 {
		t.Fatalf("expected 1 answer when rebind off, got %d", len(rec.Msg.Answer))
	}

	// Turn back on
	na.reg().rebindProtect.Store(true)

	// Authoritative responses (e.g. from CoreDNS hosts plugin) are exempt
	na.addPlugin(test.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		m := &dns.Msg{}
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.168.1.50")},
		}
		w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	}))
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	code, err = na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("code %d, err %v", code, err)
	}
	if len(rec.Msg.Answer) != 1 {
		t.Fatalf("expected authoritative response to be exempt from rebind protection, got %d", len(rec.Msg.Answer))
	}

	// Local domain (e.g. .lan) is exempt even if not authoritative
	na.addPlugin(test.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		m := &dns.Msg{}
		m.SetReply(r)
		m.Authoritative = false
		m.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.168.1.50")},
		}
		w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	}))
	reqLan := &dns.Msg{}
	reqLan.SetQuestion("server.lan.", dns.TypeA)
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	code, err = na.ServeDNS(context.Background(), rec, reqLan)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("code %d, err %v", code, err)
	}
	if len(rec.Msg.Answer) != 1 {
		t.Fatalf("expected .lan domain to be exempt from rebind protection, got %d", len(rec.Msg.Answer))
	}
}

func TestServeDNSBlockModes(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("ads.example.com\n"), 0o644)
	na := newTestNoAds(t, dir)
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))

	req := &dns.Msg{}
	req.SetQuestion("ads.example.com.", dns.TypeA)

	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	code, err := na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("code %d, err %v", code, err)
	}
	if len(rec.Msg.Answer) != 1 || rec.Msg.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("default block answer = %v, want 0.0.0.0", rec.Msg.Answer)
	}

	nx := "nxdomain"
	na.reg().blockMode.Store(&nx)
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	code, err = na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeNameError || len(rec.Msg.Answer) != 0 {
		t.Fatalf("nxdomain block: code %d, answer %v", code, rec.Msg.Answer)
	}

	nd := "nodata"
	na.reg().blockMode.Store(&nd)
	rec = dnstest.NewRecorder(&test.ResponseWriter{})
	code, err = na.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess || len(rec.Msg.Answer) != 0 {
		t.Fatalf("nodata block: code %d, answer %v", code, rec.Msg.Answer)
	}
}

type captureNilWriter struct {
	*test.ResponseWriter
	wroteNil bool
}

func (w *captureNilWriter) WriteMsg(m *dns.Msg) error {
	w.wroteNil = m == nil
	return nil
}

func TestCNAMEWriterNilMsg(t *testing.T) {
	w := &captureNilWriter{ResponseWriter: &test.ResponseWriter{}}
	qw := &queryWriter{ResponseWriter: w}
	cw := &cnameWriter{ResponseWriter: qw, na: &NoAds{}}
	if err := cw.WriteMsg(nil); err != nil {
		t.Fatalf("WriteMsg(nil) = %v", err)
	}
	if !w.wroteNil || qw.wrote {
		t.Errorf("wroteNil=%v qw.wrote=%v, want true/false", w.wroteNil, qw.wrote)
	}
}

type errWriteWriter struct {
	*test.ResponseWriter
	err error
}

func (w *errWriteWriter) WriteMsg(*dns.Msg) error { return w.err }

func TestServeDNSWriteMsgError(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("ads.example.\n*.tracker.example.\n"), 0o644)
	os.WriteFile(filepath.Join(dir, customHostsFile), []byte("192.0.2.5 nas.home\n"), 0o644)
	na := newTestNoAds(t, dir)
	na.reg().safeSearch.Store(true)
	wantErr := errors.New("write failed")

	for _, tc := range []struct {
		name string
		next plugin.Handler
	}{
		{"ads.example.", test.NextHandler(dns.RcodeSuccess, nil)},
		{"use-application-dns.net.", test.NextHandler(dns.RcodeSuccess, nil)},
		{"nas.home.", test.NextHandler(dns.RcodeSuccess, nil)},
		{"www.google.com.", test.NextHandler(dns.RcodeSuccess, nil)},
		{"shop.example.", cnameUpstream("x.tracker.example.")},
		{"clean.example.", cnameUpstream("cdn.example.")},
	} {
		na.addPlugin(tc.next)
		req := new(dns.Msg).SetQuestion(tc.name, dns.TypeA)
		_, err := na.ServeDNS(context.Background(), &errWriteWriter{ResponseWriter: &test.ResponseWriter{}, err: wantErr}, req)
		if !errors.Is(err, wantErr) {
			t.Errorf("ServeDNS(%q) err = %v, want %v", tc.name, err, wantErr)
		}
	}
}

func TestNoAdsDefaultsUnified(t *testing.T) {
	off := false
	na := &NoAds{
		defSafeSearch:    true,
		defRebindProtect: &off,
		defBlockMode:     "nxdomain",
	}
	r := na.reg()
	// Calling all() triggers init(); it must not reset defRebindProtect.
	_ = r.all()
	if !r.safeSearch.Load() {
		t.Error("safeSearch = false, want true")
	}
	if r.rebindProtect.Load() {
		t.Error("rebindProtect = true, want false")
	}
	if bm := r.blockMode.Load(); bm == nil || *bm != "nxdomain" {
		t.Errorf("blockMode = %v, want nxdomain", bm)
	}
}
