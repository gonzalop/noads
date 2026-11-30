package noads

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

func TestParseClients(t *testing.T) {
	sc, err := parseClients([]string{
		" 192.168.1.40 ",
		"",
		"10.0.0.7/24 # kids' room",
		"::ffff:192.168.2.1",
		"FD00::/8",
		"2001:db8::1/128",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := "192.168.1.40|10.0.0.0/24 # kids' room|192.168.2.1|fd00::/8|2001:db8::1"
	if got := strings.Join(sc.Clients, "|"); got != want {
		t.Errorf("clients = %q, want %q", got, want)
	}
	for _, bad := range [][]string{
		nil,
		{"", "  "},
		{"192.168.1"},
		{"example.com"},
		{"10.0.0.0/33"},
		{"fe80::1%eth0"},
		{"# just a note"},
		{"10.0.0.1 # " + strings.Repeat("x", maxClientNote+1)},
	} {
		if _, err := parseClients(bad, false); err == nil {
			t.Errorf("parseClients(%q) accepted", bad)
		}
	}
}

func TestClientScopeApplies(t *testing.T) {
	only, _ := parseClients([]string{"192.168.1.40", "10.0.0.0/24"}, false)
	except, _ := parseClients([]string{"192.168.1.40"}, true)
	ip := netip.MustParseAddr
	tests := []struct {
		sc     *clientScope
		client netip.Addr
		want   bool
	}{
		{nil, ip("192.168.1.40"), true},
		{nil, netip.Addr{}, true},
		{only, ip("192.168.1.40"), true},
		{only, ip("10.0.0.200"), true},
		{only, ip("192.168.1.41"), false},
		{only, netip.Addr{}, false},
		{except, ip("192.168.1.40"), false},
		{except, ip("192.168.1.41"), true},
		{except, netip.Addr{}, true},
	}
	for _, tc := range tests {
		if got := tc.sc.applies(tc.client); got != tc.want {
			t.Errorf("%+v applies(%v) = %v, want %v", tc.sc, tc.client, got, tc.want)
		}
	}
}

func TestDNSClient(t *testing.T) {
	tests := []struct {
		addr net.Addr
		want string
	}{
		{&net.UDPAddr{IP: net.ParseIP("192.168.1.40"), Port: 53}, "192.168.1.40"},
		{&net.UDPAddr{IP: net.ParseIP("::ffff:192.168.1.40"), Port: 53}, "192.168.1.40"},
		{&net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 53, Zone: "eth0"}, "fe80::1"},
		{nil, "invalid IP"},
	}
	for _, tc := range tests {
		if got := dnsClient(tc.addr).String(); got != tc.want {
			t.Errorf("dnsClient(%v) = %s, want %s", tc.addr, got, tc.want)
		}
	}
}

// query asks na for name as client and reports whether it was blocked.
func query(t *testing.T, na *NoAds, name, client string) bool {
	t.Helper()
	req := &dns.Msg{}
	req.SetQuestion(name, dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{RemoteIP: client})
	if _, err := na.ServeDNS(context.Background(), rec, req); err != nil {
		t.Fatal(err)
	}
	return rec.Msg != nil && len(rec.Msg.Answer) == 1 && rec.Msg.Answer[0].(*dns.A).A.Equal(net.IPv4zero)
}

func TestClientsBlockAndPersist(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))
	kids, err := na.createList(dir, "Kids")
	if err != nil {
		t.Fatal(err)
	}
	writeList(t, dir, kids, "*.social.example\n")
	writeList(t, dir, na.reg().allow, "ok.social.example\n")
	na.FromDir(dir)

	only, _ := parseClients([]string{"192.168.1.40 # tablet"}, false)
	if err := na.setClients(dir, kids, only); err != nil {
		t.Fatal(err)
	}
	if !query(t, na, "www.social.example.", "192.168.1.40") {
		t.Error("not blocked for a client in the scope")
	}
	if query(t, na, "www.social.example.", "192.168.1.41") {
		t.Error("blocked for a client outside the scope")
	}

	// The allowlist only for another client: the tablet still gets the block.
	adults, _ := parseClients([]string{"192.168.1.10"}, false)
	if err := na.setClients(dir, na.reg().allow, adults); err != nil {
		t.Fatal(err)
	}
	if !query(t, na, "ok.social.example.", "192.168.1.40") {
		t.Error("allowlist for another client exempted the tablet")
	}

	fresh := newTestNoAds(t, dir)
	fresh.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))
	if sc := fresh.src.get(kids.id).scope.Load(); sc == nil || sc.Except || strings.Join(sc.Clients, "|") != "192.168.1.40 # tablet" {
		t.Errorf("scope not restored: %+v", sc)
	}
	if !query(t, fresh, "www.social.example.", "192.168.1.40") || query(t, fresh, "www.social.example.", "192.168.1.41") {
		t.Error("restored scope does not apply")
	}

	if err := na.setClients(dir, kids, nil); err != nil {
		t.Fatal(err)
	}
	if !query(t, na, "www.social.example.", "192.168.1.41") {
		t.Error("clearing the scope did not apply the list to everyone")
	}
}

func TestUIClients(t *testing.T) {
	u, h := newTestUI(t)
	w := do(h, http.MethodPut, "/api/sources/lists/clients", `{"except":true,"clients":["192.168.1.10 # work laptop",""]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("set: %d %s", w.Code, w.Body)
	}
	if info := decode[sourceInfo](t, w); info.Clients == nil || !info.Clients.Except || info.Clients.Clients[0] != "192.168.1.10 # work laptop" {
		t.Errorf("response: %+v", info.Clients)
	}

	check := func(client string) checkResponse {
		w := do(h, http.MethodGet, "/api/check?domain=ads.example.com&client="+client, "")
		if w.Code != http.StatusOK {
			t.Fatalf("check %q: %d %s", client, w.Code, w.Body)
		}
		return decode[checkResponse](t, w)
	}
	if r := check("192.168.1.10"); r.Blocked || r.Applies["lists"] || r.Client != "192.168.1.10" {
		t.Errorf("excepted client: %+v", r)
	}
	if r := check("192.168.1.11"); !r.Blocked || !r.Applies["lists"] {
		t.Errorf("other client: %+v", r)
	}
	if r := check(""); !r.Blocked || r.Client != "" {
		t.Errorf("no client: %+v", r)
	}
	if w := do(h, http.MethodGet, "/api/check?domain=ads.example.com&client=10.0.0.0/8", ""); w.Code != http.StatusBadRequest {
		t.Errorf("subnet as client: got %d", w.Code)
	}

	if w := do(h, http.MethodPut, "/api/sources/lists/clients", `{"clients":["nope"]}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad client: got %d", w.Code)
	}
	if w := do(h, http.MethodPut, "/api/sources/nope/clients", `{"clients":[]}`); w.Code != http.StatusNotFound {
		t.Errorf("unknown source: got %d", w.Code)
	}
	if w := do(h, http.MethodPut, "/api/sources/lists/clients", `{"except":true,"clients":[]}`); w.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", w.Code, w.Body)
	}
	if u.na.reg().downloaded.scope.Load() != nil {
		t.Error("clearing left a scope")
	}
}

func TestParseAliases(t *testing.T) {
	al, err := parseAliases([]string{
		" 192.168.1.10 Living room TV ",
		"# comment line",
		"",
		"192.168.1.20 # Bedroom Apple TV",
		"192.168.1.30 = Office PC",
		"::ffff:192.168.1.40 Guest Phone",
		"2001:db8::1 Alice Laptop",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(al.names) != 5 {
		t.Fatalf("len = %d, want 5", len(al.names))
	}
	if al.names["192.168.1.10"] != "Living room TV" ||
		al.names["192.168.1.20"] != "Bedroom Apple TV" ||
		al.names["192.168.1.30"] != "Office PC" ||
		al.names["192.168.1.40"] != "Guest Phone" ||
		al.names["2001:db8::1"] != "Alice Laptop" {
		t.Errorf("unexpected names: %+v", al.names)
	}
	wantLines := []string{
		"192.168.1.10 Living room TV",
		"192.168.1.20 Bedroom Apple TV",
		"192.168.1.30 Office PC",
		"192.168.1.40 Guest Phone",
		"2001:db8::1 Alice Laptop",
	}
	if strings.Join(al.lines, "|") != strings.Join(wantLines, "|") {
		t.Errorf("lines = %v, want %v", al.lines, wantLines)
	}

	empty, err := parseAliases([]string{"", "  ", "# only comments"})
	if err != nil || empty != nil {
		t.Errorf("parseAliases(empty) = (%v, %v), want (nil, nil)", empty, err)
	}

	for _, bad := range [][]string{
		{"192.168.1.10"}, // no name
		{"192.168.1.10 # "},
		{"192.168.1.10 = "},
		{"192.168.1.0/24 Subnet"},
		{"not-an-ip Device"},
		{"192.168.1.10 " + strings.Repeat("a", maxClientAlias+1)},
		{"192.168.1.10 invalid\x00char"},
		{"192.168.1.10 First", "192.168.1.10 Second"}, // duplicate
	} {
		if _, err := parseAliases(bad); err == nil {
			t.Errorf("parseAliases(%q) accepted, want error", bad)
		}
	}
}

func TestClientIPAndNotes(t *testing.T) {
	na := &NoAds{}
	al, err := parseAliases([]string{
		"192.168.1.10 Living room TV",
		"192.168.1.20 Office PC",
	})
	if err != nil {
		t.Fatal(err)
	}
	na.reg().aliases.Store(al)

	if got := na.clientIP("Living room TV"); got != "192.168.1.10" {
		t.Errorf("clientIP(Living room TV) = %q, want 192.168.1.10", got)
	}
	if got := na.clientIP("living room tv"); got != "192.168.1.10" {
		t.Errorf("clientIP(living room tv) = %q, want 192.168.1.10", got)
	}
	if got := na.clientIP("192.168.1.10"); got != "192.168.1.10" {
		t.Errorf("clientIP(192.168.1.10) = %q, want 192.168.1.10", got)
	}
	if got := na.clientIP("Unknown"); got != "Unknown" {
		t.Errorf("clientIP(Unknown) = %q, want Unknown", got)
	}
	if got := na.clientIP(""); got != "" {
		t.Errorf("clientIP() = %q, want empty", got)
	}

	aliases := na.clientAliases()
	if aliases["192.168.1.10"] != "Living room TV" || aliases["192.168.1.20"] != "Office PC" {
		t.Errorf("clientAliases() = %+v", aliases)
	}
}

func TestResolveClientName(t *testing.T) {
	na := &NoAds{}

	if name := na.resolveClientName(""); name != "" {
		t.Errorf("empty IP resolved to %q", name)
	}

	na.reg().ptrCache.set("192.168.1.99", "cached-device", time.Now().Add(time.Hour))
	if name := na.resolveClientName("192.168.1.99"); name != "cached-device" {
		t.Errorf("got %q, want cached-device", name)
	}

	na.reg().custom.Store(&customHosts{
		ptrs: map[netip.Addr]string{
			netip.MustParseAddr("192.168.1.99"): "custom-device",
		},
	})
	if name := na.resolveClientName("192.168.1.99"); name != "custom-device" {
		t.Errorf("got %q, want custom-device", name)
	}

	al, _ := parseAliases([]string{"192.168.1.99 My Tablet"})
	na.reg().aliases.Store(al)
	if name := na.resolveClientName("192.168.1.99"); name != "My Tablet" {
		t.Errorf("got %q, want My Tablet", name)
	}

	aliases := na.clientAliases()
	if aliases["192.168.1.99"] != "My Tablet" {
		t.Errorf("clientAliases()[192.168.1.99] = %q", aliases["192.168.1.99"])
	}
}

func drainPTRSem(c *ptrCache) {
	for range maxPTRLookups {
		c.sem <- struct{}{}
	}
	for range maxPTRLookups {
		<-c.sem
	}
}

func TestPTRCacheBoundsRetryAndConcurrency(t *testing.T) {
	orig := lookupPTR
	t.Cleanup(func() { lookupPTR = orig })

	// 1. Transient failure uses negative TTL and retries after expiry.
	var calls atomic.Int32
	lookupPTR = func(context.Context, string) ([]string, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("temporary failure")
		}
		return []string{"laptop.lan."}, nil
	}
	var c ptrCache
	now := time.Now()
	if got := c.getOrLookup("192.0.2.10", now); got != "" {
		t.Fatalf("first lookup returned %q, want empty", got)
	}
	drainPTRSem(&c)
	if got := c.getOrLookup("192.0.2.10", now.Add(10*time.Second)); got != "" || calls.Load() != 1 {
		t.Fatalf("negative cache miss/retry too early: got=%q calls=%d", got, calls.Load())
	}
	if got := c.getOrLookup("192.0.2.10", now.Add(ptrNegativeTTL+time.Second)); got != "" {
		t.Fatalf("retry trigger returned %q, want empty", got)
	}
	drainPTRSem(&c)
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2 after negative TTL expired", calls.Load())
	}
	if got := c.getOrLookup("192.0.2.10", now.Add(ptrNegativeTTL+2*time.Second)); got != "laptop.lan" {
		t.Errorf("got %q, want laptop.lan", got)
	}

	// 2. Concurrent background lookups are bounded by maxPTRLookups.
	started := make(chan struct{}, maxPTRLookups+4)
	release := make(chan struct{})
	lookupPTR = func(context.Context, string) ([]string, error) {
		started <- struct{}{}
		<-release
		return nil, errors.New("done")
	}
	var bounded ptrCache
	for i := range maxPTRLookups + 4 {
		bounded.getOrLookup(fmt.Sprintf("192.0.2.%d", i+1), now)
	}
	for range maxPTRLookups {
		<-started
	}
	select {
	case <-started:
		t.Fatal("more than maxPTRLookups concurrent PTR lookups ran")
	default:
	}
	close(release)
	drainPTRSem(&bounded)

	// 3. Cache entry count is capped at maxPTRCache.
	var capped ptrCache
	for i := range maxPTRCache + 50 {
		capped.set(fmt.Sprintf("10.0.%d.%d", i/256, i%256), "host", now.Add(time.Duration(i+1)*time.Minute))
	}
	capped.mu.Lock()
	n := len(capped.entries)
	capped.mu.Unlock()
	if n > maxPTRCache {
		t.Errorf("cache size = %d, want <= %d", n, maxPTRCache)
	}
}

func TestHostsFileAliases(t *testing.T) {
	dir := t.TempDir()
	hostsPath := filepath.Join(dir, "dhcp.hosts")
	initial := "# comment\n10.1.1.5 gdesktop ser9 # inline comment\n192.168.100.42 Pixel-10.ng.home.arpa\n"
	if err := os.WriteFile(hostsPath, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}

	na := &NoAds{hostsFile: hostsPath}
	na.FromDir(dir)

	// 1. Resolves names and reverse clientIP lookups from hosts_file.
	if got := na.resolveClientName("10.1.1.5"); got != "gdesktop" {
		t.Errorf("resolveClientName(10.1.1.5) = %q, want gdesktop", got)
	}
	if got := na.resolveClientName("192.168.100.42"); got != "pixel-10.ng.home.arpa" {
		t.Errorf("resolveClientName(192.168.100.42) = %q, want pixel-10.ng.home.arpa", got)
	}
	if got := na.clientIP("ser9"); got != "10.1.1.5" {
		t.Errorf("clientIP(ser9) = %q, want 10.1.1.5", got)
	}
	if got := na.clientIP("PIXEL-10.NG.HOME.ARPA."); got != "192.168.100.42" {
		t.Errorf("clientIP(PIXEL-10.NG.HOME.ARPA.) = %q, want 192.168.100.42", got)
	}

	// 2. Precedence: manual aliases > custom.hosts > hosts_file > ptrCache.
	na.reg().ptrCache.set("192.168.100.42", "stale-ptr", time.Now().Add(time.Hour))
	if got := na.resolveClientName("192.168.100.42"); got != "pixel-10.ng.home.arpa" {
		t.Errorf("hosts_file should beat ptrCache: got %q", got)
	}
	na.reg().custom.Store(&customHosts{
		ptrs: map[netip.Addr]string{netip.MustParseAddr("192.168.100.42"): "custom-pixel"},
	})
	if got := na.resolveClientName("192.168.100.42"); got != "custom-pixel" {
		t.Errorf("custom.hosts should beat hosts_file: got %q", got)
	}
	al, _ := parseAliases([]string{"192.168.100.42 My Pixel"})
	na.reg().aliases.Store(al)
	if got := na.resolveClientName("192.168.100.42"); got != "My Pixel" {
		t.Errorf("manual alias should beat all: got %q", got)
	}
	aliases := na.clientAliases()
	if aliases["10.1.1.5"] != "gdesktop" || aliases["192.168.100.42"] != "My Pixel" {
		t.Errorf("clientAliases() = %+v", aliases)
	}

	// 3. ReloadIfChanged picks up hosts_file updates without requiring blocklist changes.
	updated := "10.1.1.5 gdesktop\n192.168.100.55 new-laptop.ng.home.arpa\n"
	if err := os.WriteFile(hostsPath, []byte(updated), 0644); err != nil {
		t.Fatal(err)
	}
	na.ReloadIfChanged(dir)
	if got := na.resolveClientName("192.168.100.55"); got != "new-laptop.ng.home.arpa" {
		t.Errorf("after reload, resolveClientName(192.168.100.55) = %q", got)
	}

	// 4. Removing hosts_file clears hosts_file aliases cleanly.
	if err := os.Remove(hostsPath); err != nil {
		t.Fatal(err)
	}
	na.ReloadIfChanged(dir)
	if got := na.clientIP("new-laptop.ng.home.arpa"); got != "new-laptop.ng.home.arpa" {
		t.Errorf("after removal, clientIP still resolved to %q", got)
	}
}
