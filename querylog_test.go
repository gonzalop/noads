package noads

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json/v2"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

func TestServeDNSQueryLog(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("ads.example\n*.tracker.example\n"), 0644)
	os.WriteFile(filepath.Join(dir, allowFile), []byte("ok.example\n"), 0644)
	na := newTestNoAds(t, dir)
	na.qlog = newQueryLog(time.Hour)

	tests := []struct {
		name, upstream string // upstream: CNAME target the next plugin answers with
		qtype          uint16
		result         queryResult
		by, via        string
		rcode          int
	}{
		{name: "www.example.", upstream: "cdn.example.", qtype: dns.TypeA, result: resForwarded},
		{name: "ADS.example.", qtype: dns.TypeA, result: resBlocked, by: "lists"},
		{name: "ads.example.", qtype: dns.TypeMX, result: resBlocked, by: "lists"},
		{name: "m.shop.example.", upstream: "x.tracker.example.", qtype: dns.TypeA, result: resCNAME, by: "lists", via: "x.tracker.example."},
		{name: "ok.example.", upstream: "cdn.example.", qtype: dns.TypeA, result: resAllowed},
		{name: "use-application-dns.net.", qtype: dns.TypeA, result: resSignal, rcode: dns.RcodeNameError},
	}
	for _, tc := range tests {
		na.addPlugin(cnameUpstream(tc.upstream))
		req := &dns.Msg{}
		req.SetQuestion(tc.name, tc.qtype)
		na.ServeDNS(context.Background(), dnstest.NewRecorder(&test.ResponseWriter{}), req)
		var e queryEntry
		select {
		case e = <-na.qlog.ch:
		default:
			t.Fatalf("%s: nothing logged", tc.name)
		}
		if e.name != tc.name || e.qtype != tc.qtype || e.result != tc.result || e.by != tc.by || e.via != tc.via || e.rcode != tc.rcode {
			t.Errorf("%s: logged %+v, want result %v by %q via %q rcode %d", tc.name, e, tc.result, tc.by, tc.via, tc.rcode)
		}
		if !e.client.IsValid() || e.at == 0 {
			t.Errorf("%s: logged %+v, want a client and a time", tc.name, e)
		}
	}
}

func TestQueryLogDrops(t *testing.T) {
	l := newQueryLog(time.Hour)
	for range queryLogQueue + 3 {
		l.add(queryEntry{name: "a."})
	}
	if got := l.dropped.Load(); got != 3 {
		t.Errorf("dropped %d, want 3", got)
	}
}

// readSegments returns the lines of every log file in dir, oldest first.
func readSegments(t *testing.T, dir string) []map[string]any {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "*"+segmentExt))
	var out []map[string]any
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		zr, err := gzip.NewReader(fh)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		sc := bufio.NewScanner(zr)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Fatalf("%s: line %q: %v", f, sc.Text(), err)
			}
			out = append(out, m)
		}
		if err := sc.Err(); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		fh.Close()
	}
	return out
}

// startLog starts a query log in a new directory, stopped at the end of
// the test.
func startLog(t *testing.T) *queryLog {
	t.Helper()
	l := newQueryLog(24 * time.Hour)
	l.dir = filepath.Join(t.TempDir(), "querylog")
	l.start()
	t.Cleanup(func() { l.stop() })
	return l
}

func TestQueryLogWrite(t *testing.T) {
	for range 3 {
		l := newQueryLog(24 * time.Hour)
		l.dir = filepath.Join(t.TempDir(), "querylog")
		l.start()
		now := time.Now()
		client := netip.MustParseAddr("192.168.1.40")
		l.add(queryEntry{at: now.UnixNano(), dur: 1500 * time.Microsecond, name: "WWW.Example.", qtype: dns.TypeA, client: client})
		l.add(queryEntry{at: now.UnixNano(), name: "ads.example.", qtype: dns.TypeAAAA, client: client, result: resBlocked, by: "lists"})
		l.add(queryEntry{at: now.UnixNano(), name: "m.shop.example.", qtype: 65280, rcode: 99, result: resCNAME, by: "social", via: "x.Tracker.example."})
		l.add(queryEntry{at: now.UnixNano(), name: "q\"uote\\.example.", qtype: dns.TypeA})
		l.stop()

		if time.Now().Truncate(time.Hour) != now.Truncate(time.Hour) {
			continue
		}

		lines := readSegments(t, l.dir)
		if len(lines) != 4 {
			t.Fatalf("%d lines, want 4: %v", len(lines), lines)
		}
		first := lines[0]
		for k, want := range map[string]any{"client": "192.168.1.40", "name": "www.example", "type": "A", "rcode": "NOERROR", "result": "forwarded", "ms": 1.5} {
			if first[k] != want {
				t.Errorf("first line %s = %v, want %v", k, first[k], want)
			}
		}
		if _, ok := first["source"]; ok {
			t.Errorf("first line has a source: %v", first)
		}
		if ts, _ := first["time"].(string); !strings.HasSuffix(ts, "Z") {
			t.Errorf("time %q, want UTC", ts)
		}
		third := lines[2]
		for k, want := range map[string]any{"client": "", "type": "TYPE65280", "rcode": 99.0, "result": "cname", "source": "social", "via": "x.tracker.example"} {
			if third[k] != want {
				t.Errorf("third line %s = %v, want %v", k, third[k], want)
			}
		}
		if lines[3]["name"] != `q"uote\.example` {
			t.Errorf("name %v, want it unescaped", lines[3]["name"])
		}

		s, err := l.loadSum(now.Truncate(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		m := now.Sub(now.Truncate(time.Hour)) / time.Minute // hours are UTC-aligned
		if s.Minutes[m] != [2]int64{4, 2} {
			t.Errorf("minute %d = %v, want 4 queries, 2 blocked", m, s.Minutes[m])
		}
		if s.Clients["192.168.1.40"] != 2 || s.ClientsBlocked["192.168.1.40"] != 1 || s.Blocked["ads.example"] != 1 || s.Sources["social"] != 1 || s.Domains["www.example"] != 1 {
			t.Errorf("summary %+v", s)
		}

		// A restart in the same hour carries on with the saved counts.
		l.start()
		l.add(queryEntry{at: now.UnixNano(), name: "www.example.", qtype: dns.TypeA})
		l.stop()
		if time.Now().Truncate(time.Hour) != now.Truncate(time.Hour) {
			continue
		}
		s, _ = l.loadSum(now.Truncate(time.Hour))
		if s.Minutes[m][0] != 5 || s.Domains["www.example"] != 2 {
			t.Errorf("after restart: minute %v, www %d; want 5 queries, www 2", s.Minutes[m], s.Domains["www.example"])
		}
		if n := len(readSegments(t, l.dir)); n != 5 {
			t.Errorf("after restart: %d lines, want 5", n)
		}
		return
	}
	t.Fatal("hour boundary repeatedly crossed during test")
}

// newWriter returns a writer counting hour h, without a goroutine, so
// tests do not depend on the clock.
func newWriter(t *testing.T, h time.Time) *logWriter {
	t.Helper()
	l := newQueryLog(time.Hour)
	l.dir = t.TempDir()
	os.Mkdir(filepath.Join(l.dir, "sum"), 0o750)
	w := &logWriter{l: l}
	w.startHour(h)
	return w
}

func TestQueryLogRotates(t *testing.T) {
	h := time.Date(2026, 10, 29, 14, 0, 0, 0, time.UTC)
	w := newWriter(t, h)
	l := w.l
	w.record(queryEntry{at: h.Add(-time.Minute).UnixNano(), name: "late.example."}) // queued before the hour changed
	w.record(queryEntry{at: h.Add(time.Hour + time.Minute).UnixNano(), name: "a.example."})
	w.record(queryEntry{at: h.Add(time.Hour + 2*time.Minute).UnixNano(), name: "b.example.", result: resBlocked, by: "lists"})
	w.closeSegment()
	l.saveCur()

	files, _ := filepath.Glob(filepath.Join(l.dir, "*"+segmentExt))
	if len(files) != 2 {
		t.Errorf("files %v, want one per hour", files)
	}
	old, err := l.loadSum(h)
	if err != nil || old.Minutes[0][0] != 1 {
		t.Errorf("first hour %+v (%v), want the late query in its first minute", old, err)
	}
	next, err := l.loadSum(h.Add(time.Hour))
	if err != nil || next.Minutes[1] != [2]int64{1, 0} || next.Minutes[2] != [2]int64{1, 1} {
		t.Errorf("second hour %+v (%v)", next, err)
	}
}

func TestQueryLogCleanup(t *testing.T) {
	l := newQueryLog(48 * time.Hour)
	l.dir = t.TempDir()
	os.Mkdir(filepath.Join(l.dir, "sum"), 0o750)
	now := time.Date(2026, 10, 29, 12, 30, 0, 0, time.UTC)
	files := map[string]bool{ // name: kept
		"2026-10-27T10-59-59Z.jsonl.gz":   false,
		"2026-10-27T11-05-00Z-1.jsonl.gz": false, // up to 12:05, before the cutoff (12:30)
		"2026-10-27T11-45-00Z.jsonl.gz":   true,  // may hold queries up to 12:45
		"2026-10-29T12-00-00Z.jsonl.gz":   true,
		"sum/2026-10-27T10Z.json":         false,
		"sum/.2026-10-27T10Z.json-12345":  false, // left by a power cut while saving
		"sum/.2026-10-27T12Z.json-6789":   true,
		"sum/2026-10-27T11Z.json":         false,
		"sum/2026-10-27T12Z.json":         true,
		"notes.txt":                       true,
	}
	for f := range files {
		os.WriteFile(filepath.Join(l.dir, f), nil, 0o640)
	}
	l.cleanup(now)
	for f, kept := range files {
		_, err := os.Stat(filepath.Join(l.dir, f))
		if (err == nil) != kept {
			t.Errorf("%s: kept %v, want %v", f, err == nil, kept)
		}
	}
}

func TestSumCapsKeys(t *testing.T) {
	s := newHourSum(time.Time{})
	for i := range sumMaxKeys + 10 {
		s.count(time.Time{}, string(rune('a'+i%26))+strings.Repeat("x", i/26), "", false, "", 0, 0)
	}
	s.count(time.Time{}, "a", "", false, "", 0, 0)
	if len(s.Domains) != sumMaxKeys || s.Domains["a"] != 2 || s.Minutes[0][0] != sumMaxKeys+11 {
		t.Errorf("%d domains, a %d, minute %d", len(s.Domains), s.Domains["a"], s.Minutes[0][0])
	}

	// Saving caps each map to sumKeepTop (topMap truncation).
	l := newQueryLog(time.Hour)
	l.dir = t.TempDir()
	os.Mkdir(filepath.Join(l.dir, "sum"), 0o750)
	l.cur = s
	l.saveCur()
	saved, err := l.loadSum(s.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Domains) != sumKeepTop {
		t.Errorf("saved domains len = %d, want %d", len(saved.Domains), sumKeepTop)
	}
	if saved.Domains["a"] != 2 {
		t.Errorf("saved domain 'a' count = %d, want 2", saved.Domains["a"])
	}
}

func TestQueryLogStats(t *testing.T) {
	l := newQueryLog(30 * 24 * time.Hour)
	l.dir = t.TempDir()
	os.Mkdir(filepath.Join(l.dir, "sum"), 0o750)
	loc := time.FixedZone("test", 2*3600)
	now := time.Date(2026, 10, 29, 14, 20, 0, 0, loc)
	cur := now.Truncate(time.Hour)

	prev := newHourSum(cur.Add(-time.Hour))
	prev.Minutes[30] = [2]int64{10, 4} // 13:30
	prev.Domains = map[string]int64{"a.example": 7, "b.example": 3}
	prev.Blocked = map[string]int64{"b.example": 3}
	prev.Clients = map[string]int64{"192.168.1.40": 10}
	prev.Types = map[string]int64{"A": 10}
	prev.DurMsSum, prev.DurCount = 1.5, 10
	prev.DurHist[2] = 10 // 0.1 to 0.2 ms
	l.mu.Lock()
	l.cur = prev
	l.mu.Unlock()
	l.saveCur()
	old := newHourSum(cur.Add(-48 * time.Hour))
	old.Minutes[0] = [2]int64{100, 0}
	l.mu.Lock()
	l.cur = old
	l.mu.Unlock()
	l.saveCur()

	l.mu.Lock()
	l.cur = newHourSum(cur)
	l.cur.count(now, "a.example", "192.168.1.41", false, "", 2*time.Millisecond, dns.TypeA)
	l.cur.count(now, "c.example", "192.168.1.41", true, "lists", 4*time.Millisecond, dns.TypeAAAA)
	l.mu.Unlock()

	st, ok := l.stats("24h", now)
	if !ok {
		t.Fatal("24h not accepted")
	}
	if len(st.Queries) != 96 || st.Step != 900 {
		t.Fatalf("%d buckets of %d s, want 96 of 900", len(st.Queries), st.Step)
	}
	if want := time.Date(2026, 10, 28, 14, 30, 0, 0, loc); !st.Start.Equal(want) {
		t.Errorf("start %v, want %v", st.Start, want)
	}
	if st.Queries[92] != 10 || st.Blocked[92] != 4 || st.Queries[95] != 2 || st.Blocked[95] != 1 {
		t.Errorf("last buckets %v / %v", st.Queries[92:], st.Blocked[92:])
	}
	if st.Total != 12 || st.TotalBlocked != 5 {
		t.Errorf("totals %d / %d, want 12 / 5 (the hour two days ago is out of range)", st.Total, st.TotalBlocked)
	}
	// 10 queries of 0.1-0.2 ms from a saved hour, then 2 and 4 ms.
	if math.Abs(st.MedianMs-0.16) > 1e-9 || math.Abs(st.P95Ms-3.2) > 1e-9 {
		t.Errorf("median %v, p95 %v, want 0.16 and 3.2", st.MedianMs, st.P95Ms)
	}
	if len(st.TopDomains) != 3 || st.TopDomains[0] != (countEntry{Name: "a.example", Count: 8}) {
		t.Errorf("top domains %v", st.TopDomains)
	}
	if len(st.TopClients) != 2 || st.TopClients[1] != (countEntry{Name: "192.168.1.41", Count: 2, Blocked: 1}) {
		t.Errorf("top clients %v, want .41 with 1 of 2 blocked", st.TopClients)
	}
	if len(st.Types) != 2 || st.Types[0] != (countEntry{Name: "A", Count: 11}) {
		t.Errorf("types %v, want A 11 (10 from a saved hour) and AAAA 1", st.Types)
	}
	if len(st.Sources) != 1 || st.Sources[0].Name != "lists" {
		t.Errorf("sources %v", st.Sources)
	}

	// Mutating a returned statsResponse must not alter the cache.
	st.Queries[92] = 999
	st.TopClients[0].Note = "dirty"
	st.TopDomains[0].Name = "dirty"

	// Cached: a new query shows up only after the range's ttl.
	l.mu.Lock()
	l.cur.count(now, "a.example", "", false, "", 0, 0)
	l.mu.Unlock()
	cached, _ := l.stats("24h", now.Add(time.Second))
	if cached.Total != 12 {
		t.Errorf("total %d, want the cached 12", cached.Total)
	}
	if cached.Queries[92] != 10 || cached.TopClients[0].Note != "" || cached.TopDomains[0].Name != "a.example" {
		t.Errorf("cached stats polluted by caller mutation: q=%d note=%q domain=%q", cached.Queries[92], cached.TopClients[0].Note, cached.TopDomains[0].Name)
	}
	cached.TopClients[0].Note = "dirty2"
	if again, _ := l.stats("24h", now.Add(2*time.Second)); again.TopClients[0].Note != "" {
		t.Errorf("cached hit polluted by caller mutation: note=%q", again.TopClients[0].Note)
	}
	if st, _ := l.stats("24h", now.Add(time.Minute)); st.Total != 13 {
		t.Errorf("total %d, want 13 after the cache expired", st.Total)
	}
	if st, _ := l.stats("30d", now); st.Total != 113 || len(st.Queries) != 60 {
		t.Errorf("30d: total %d in %d buckets, want 113 in 60", st.Total, len(st.Queries))
	}
	if _, ok := l.stats("2h", now); ok {
		t.Error("2h accepted")
	}
}

func TestUIStats(t *testing.T) {
	u, h := newTestUI(t)
	var off statsResponse
	if err := json.Unmarshal(do(h, "GET", "/api/stats", "").Body.Bytes(), &off); err != nil || off.Enabled {
		t.Fatalf("without querylog: %+v (%v), want enabled false", off, err)
	}

	u.na.qlog = newQueryLog(time.Hour)
	u.na.qlog.dir = t.TempDir()
	now := time.Now()
	u.na.qlog.cur = newHourSum(now.Truncate(time.Hour))
	u.na.qlog.cur.count(now, "a.example", "192.168.1.40", false, "", 0, 0)
	sc, _ := parseClients([]string{"192.168.1.40 # tablet", "10.0.0.0/8 # lan"}, false)
	u.na.reg().get(firstListID).scope.Store(sc)

	if w := do(h, "GET", "/api/stats?range=2h", ""); w.Code != 400 {
		t.Errorf("range 2h: %d, want 400", w.Code)
	}
	var st statsResponse
	json.Unmarshal(do(h, "GET", "/api/stats?range=1h", "").Body.Bytes(), &st)
	if !st.Enabled || st.Total != 1 || len(st.TopClients) != 1 || st.TopClients[0].Note != "tablet" {
		t.Errorf("stats %+v", st)
	}
	if st.Range != "1h" || len(st.Ranges) != 1 || st.Ranges[0] != (statsRangeInfo{Name: "1h", Span: 3600, Refresh: 10}) {
		t.Errorf("ranges %q %+v, want only 1h", st.Range, st.Ranges)
	}
	// Longer standard ranges and omitted range clamp to keep (1h).
	for _, url := range []string{"/api/stats", "/api/stats?range=30d"} {
		var clamped statsResponse
		w := do(h, "GET", url, "")
		if w.Code != 200 {
			t.Fatalf("%s: status %d", url, w.Code)
		}
		json.Unmarshal(w.Body.Bytes(), &clamped)
		if clamped.Range != "1h" {
			t.Errorf("%s: range %q, want 1h", url, clamped.Range)
		}
	}
}

func TestStatsRangesFor(t *testing.T) {
	cases := []struct {
		keep time.Duration
		want []string
	}{
		{30 * time.Minute, []string{"1h"}},
		{time.Hour, []string{"1h"}},
		{90 * time.Minute, []string{"1h"}},
		{6 * time.Hour, []string{"1h", "6h"}},
		{24 * time.Hour, []string{"1h", "24h"}},
		{25 * time.Hour, []string{"1h", "24h", "25h"}},
		{36 * time.Hour, []string{"1h", "24h", "36h"}},
		{48 * time.Hour, []string{"1h", "24h", "2d"}},
		{5 * 24 * time.Hour, []string{"1h", "24h", "5d"}},
		{7 * 24 * time.Hour, []string{"1h", "24h", "7d"}},
		{10 * 24 * time.Hour, []string{"1h", "24h", "7d", "10d"}},
		{14 * 24 * time.Hour, []string{"1h", "24h", "7d", "14d"}},
		{30 * 24 * time.Hour, []string{"1h", "24h", "7d", "30d"}},
		{90 * 24 * time.Hour, []string{"1h", "24h", "7d", "30d"}},
	}
	for _, tc := range cases {
		got := statsRangesFor(tc.keep)
		names := make([]string, len(got))
		for i, r := range got {
			names[i] = r.name
			if r.step <= 0 || r.span%r.step != 0 {
				t.Errorf("keep=%v range %s: span %v not divisible by step %v", tc.keep, r.name, r.span, r.step)
			}
		}
		if !slices.Equal(names, tc.want) {
			t.Errorf("keep=%v: got %v, want %v", tc.keep, names, tc.want)
		}
	}

	// Verify dynamic range bucket count, clamping, and cache invalidation on keep change.
	l := newQueryLog(14 * 24 * time.Hour)
	l.dir = t.TempDir()
	now := time.Date(2026, 10, 29, 14, 20, 0, 0, time.UTC)
	st, ok := l.stats("30d", now)
	if !ok || st.Range != "14d" || len(st.Queries) != 84 || st.Step != 4*3600 {
		t.Fatalf("14d clamp: ok=%v range=%q buckets=%d step=%d", ok, st.Range, len(st.Queries), st.Step)
	}
	if _, ok := l.stats("10d", now); ok {
		t.Error("10d accepted when keep=14d")
	}
	// Changing keep via acquire invalidates the stats cache and updates ranges.
	l.acquire(5 * 24 * time.Hour)
	t.Cleanup(l.release)
	st, ok = l.stats("7d", now)
	if !ok || st.Range != "5d" || len(st.Ranges) != 3 || st.Ranges[2].Name != "5d" || len(st.Queries) != 60 || st.Step != 2*3600 {
		t.Fatalf("5d after acquire: ok=%v range=%q ranges=%+v buckets=%d step=%d", ok, st.Range, st.Ranges, len(st.Queries), st.Step)
	}
}

func TestParseKeep(t *testing.T) {
	for in, want := range map[string]time.Duration{"14d": 14 * 24 * time.Hour, "36h": 36 * time.Hour, "1h": time.Hour} {
		if got, err := parseKeep(in); err != nil || got != want {
			t.Errorf("%s: %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"30m", "d", "-1d", "x", "5"} {
		if _, err := parseKeep(in); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
}

// The cost of logging on the DNS path: compare with BenchmarkServeDNS.
func benchServeDNS(b *testing.B, withLog bool) {
	dir := b.TempDir()
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("ads.example\n*.tracker.example\n"), 0644)
	na := &NoAds{}
	na.loadSettings(dir)
	na.FromDir(dir)
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))
	if withLog {
		na.qlog = newQueryLog(time.Hour)
		na.qlog.dir = filepath.Join(dir, "querylog")
		na.qlog.start()
		defer na.qlog.stop()
	}
	names := []string{"www.example.", "ads.example.", "img.cdn.example.", "x.tracker.example."}
	reqs := make([]*dns.Msg, len(names))
	for i, n := range names {
		reqs[i] = new(dns.Msg).SetQuestion(n, dns.TypeA)
	}
	w := &test.ResponseWriter{}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		na.ServeDNS(context.Background(), w, reqs[i%len(reqs)])
	}
	if withLog {
		b.ReportMetric(float64(na.qlog.dropped.Load()), "dropped")
	}
}

func BenchmarkServeDNS(b *testing.B)         { benchServeDNS(b, false) }
func BenchmarkServeDNSQueryLog(b *testing.B) { benchServeDNS(b, true) }

// The writer's cost per query: formatting, compressing and counting.
// At 20 queries a second, 20 × this is the CPU it takes.
func BenchmarkQueryLogRecord(b *testing.B) {
	l := newQueryLog(time.Hour)
	l.dir = b.TempDir()
	w := &logWriter{l: l}
	now := time.Now()
	w.startHour(now.Truncate(time.Hour))
	defer w.closeSegment()
	names := make([]string, 500)
	for i := range names {
		names[i] = "host" + strings.Repeat("x", i%20) + ".example" + string(rune('a'+i%26)) + ".com."
	}
	client := netip.MustParseAddr("192.168.1.40")
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		w.record(queryEntry{at: now.UnixNano(), dur: time.Millisecond, name: names[i%len(names)], qtype: dns.TypeA, client: client, result: queryResult(i % 3)})
		if i%100 == 0 {
			w.flush()
		}
	}
}

// A Corefile reload starts the new instance before the old one stops: the
// writer must keep running through it, and stop with the last instance.
func TestQueryLogSharedAcrossReload(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "querylog")
	old := sharedQueryLog(dir)
	if sharedQueryLog(dir+string(filepath.Separator)) != old {
		t.Fatal("sharedQueryLog did not normalize directory path")
	}
	old.acquire(time.Hour)
	l := sharedQueryLog(dir)
	if l != old {
		t.Fatal("the new instance got another log for the same directory")
	}
	l.acquire(2 * time.Hour)
	old.release()
	if l.quit == nil {
		t.Fatal("writer stopped while the new instance uses it")
	}
	if got := time.Duration(l.keep.Load()); got != 2*time.Hour {
		t.Errorf("keep %v, want the new instance's 2h", got)
	}
	l.add(queryEntry{at: time.Now().UnixNano(), name: "after-reload.example."})
	l.release()
	if l.quit != nil {
		t.Error("writer still running after the last instance released it")
	}
	if lines := readSegments(t, dir); len(lines) != 1 || lines[0]["name"] != "after-reload.example" {
		t.Errorf("lines %v, want the query answered after the reload", lines)
	}
}

// A file that cannot be written must not log an error per query: the
// writer waits a minute before trying again, and keeps counting.
func TestQueryLogWriteErrorWaits(t *testing.T) {
	l := newQueryLog(time.Hour)
	l.dir = t.TempDir()
	os.Mkdir(filepath.Join(l.dir, "sum"), 0o750)
	w := &logWriter{l: l}
	now := time.Now()
	w.startHour(now.Truncate(time.Hour))
	// Files cannot be created under a regular file, not even by root.
	good := l.dir
	l.dir = filepath.Join(good, "not-a-dir")
	os.WriteFile(l.dir, nil, 0o640)

	w.record(queryEntry{at: now.UnixNano(), name: "a."})
	retry := w.retryAt
	if w.gz != nil || retry.Sub(now) < 50*time.Second {
		t.Fatalf("after a failed open: file %v, retry in %v; want none and about a minute", w.gz != nil, retry.Sub(now))
	}
	w.record(queryEntry{at: now.UnixNano(), name: "b."})
	if w.retryAt != retry {
		t.Error("tried to open a file again before the minute was up")
	}
	if got := l.cur.Minutes[now.Sub(w.hour)/time.Minute][0]; got != 2 {
		t.Errorf("counted %d queries, want 2 though none was written", got)
	}

	l.dir = good
	w.record(queryEntry{at: retry.Add(time.Second).UnixNano(), name: "c."})
	if w.gz == nil {
		t.Error("no file opened after the wait")
	}
	w.closeSegment()
}

// A writer that could not start is tried again when a Corefile reload
// acquires the log, though the count of instances never drops to zero.
func TestQueryLogStartRetriedOnAcquire(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "querylog")
	os.WriteFile(dir, nil, 0o644) // a file where the directory goes
	l := sharedQueryLog(dir)
	l.acquire(time.Hour)
	if l.quit != nil {
		t.Fatal("writer running without its directory")
	}
	os.Remove(dir)
	l.acquire(time.Hour) // the reload
	l.release()          // the old instance
	if l.quit == nil {
		t.Error("writer not started by the reload")
	}
	l.release()
	if l.quit != nil {
		t.Error("writer still running after the last release")
	}
}

// A summary that cannot be read is skipped: the hour starts over and the
// stats leave it out.
func TestQueryLogCorruptSummary(t *testing.T) {
	h := time.Now().Truncate(time.Hour)
	w := newWriter(t, h.Add(-time.Hour))
	w.l.keep.Store(int64(24 * time.Hour))
	w.l.cur.count(h.Add(-30*time.Minute), "a.example", "", false, "", 0, 0)
	w.l.saveCur()
	os.WriteFile(w.l.sumPath(h), []byte(`{"minutes": [[`), 0o644)

	w.startHour(h)
	if w.l.cur.Minutes != [60][2]int64{} || w.l.cur.Domains == nil {
		t.Errorf("hour after a corrupt summary: %+v, want empty", w.l.cur)
	}
	w.l.mu.Lock()
	w.l.cur = nil // so stats reads the corrupt file
	w.l.mu.Unlock()
	if st, ok := w.l.stats("24h", time.Now()); !ok || st.Total != 1 {
		t.Errorf("stats total %d, want 1 from the readable hour", st.Total)
	}
}

func TestQueryLogOpenSameSecond(t *testing.T) {
	now := time.Now()
	w := newWriter(t, now.Truncate(time.Hour))
	base := filepath.Join(w.l.dir, now.UTC().Format(segmentLayout))
	os.WriteFile(base+segmentExt, nil, 0o640)
	if !w.open(now) || filepath.Base(w.f.Name()) != filepath.Base(base)+"-1"+segmentExt {
		t.Fatalf("opened %v, want the -1 file", w.f)
	}
	w.closeSegment()
	for i := 2; i <= 9; i++ {
		os.WriteFile(fmt.Sprintf("%s-%d%s", base, i, segmentExt), nil, 0o640)
	}
	if w.open(now) || w.f != nil || !w.retryAt.After(now) {
		t.Error("opened a file though every name was taken, or did not wait to retry")
	}
}

// A write error on flush drops the file and waits before opening another;
// closing a broken file leaves the writer clean.
func TestQueryLogFlushError(t *testing.T) {
	now := time.Now()
	w := newWriter(t, now.Truncate(time.Hour))
	w.record(queryEntry{at: now.UnixNano(), name: "a."})
	w.f.Close() // the disk goes away
	w.flush()
	if w.f != nil || w.bw != nil || w.gz != nil || !w.retryAt.After(now) {
		t.Errorf("after a failed flush: file %v, retry %v; want none and a wait", w.f, w.retryAt)
	}

	w.retryAt = time.Time{}
	w.record(queryEntry{at: now.UnixNano(), name: "b."})
	w.f.Close()
	w.closeSegment()
	if w.f != nil || w.bw != nil || w.gz != nil {
		t.Error("closing a broken file left it in the writer")
	}
}

func TestQueryLogSwitch(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	na.qlog = newQueryLog(time.Hour)
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))
	query := func() int {
		req := new(dns.Msg).SetQuestion("www.example.", dns.TypeA)
		na.ServeDNS(context.Background(), dnstest.NewRecorder(&test.ResponseWriter{}), req)
		n := len(na.qlog.ch)
		for len(na.qlog.ch) > 0 {
			<-na.qlog.ch
		}
		return n
	}
	if query() != 1 {
		t.Fatal("not logged while on")
	}
	na.qlog.pausedUntil.Store(time.Now().Add(time.Hour).UnixNano())
	if query() != 0 {
		t.Error("logged while paused")
	}
	na.qlog.pausedUntil.Store(time.Now().Add(-time.Second).UnixNano())
	if query() != 1 {
		t.Error("not logged after the pause ended")
	}
	na.qlog.off.Store(true)
	if query() != 0 {
		t.Error("logged while off")
	}

	// Saved in sources.json, and read back by a new instance (a restart).
	pause := time.Now().Add(time.Hour)
	na.qlog.pausedUntil.Store(pause.UnixNano())
	if err := na.saveSettings(dir); err != nil {
		t.Fatal(err)
	}
	fresh := &NoAds{qlog: newQueryLog(time.Hour)}
	fresh.loadSettings(dir)
	if !fresh.qlog.off.Load() || fresh.qlog.pausedUntil.Load()/1e9 != pause.Unix() {
		t.Errorf("after a restart: off %v, paused until %v; want off, %v", fresh.qlog.off.Load(), fresh.qlog.pauseEnd(), pause)
	}

	// A pause that ended while CoreDNS was down is ignored.
	na.qlog.off.Store(false)
	na.qlog.pausedUntil.Store(0)
	na.saveSettings(dir)
	data, _ := os.ReadFile(filepath.Join(dir, settingsFile))
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)
	os.WriteFile(filepath.Join(dir, settingsFile), []byte(strings.Replace(string(data), "{", `{"querylog_paused": "`+past+`",`, 1)), 0o644)
	fresh = &NoAds{qlog: newQueryLog(time.Hour)}
	fresh.loadSettings(dir)
	if fresh.qlog.pausedUntil.Load() != 0 || fresh.qlog.off.Load() || !fresh.qlog.logging() {
		t.Errorf("expired pause kept: %v", fresh.qlog.pauseEnd())
	}
}

func TestUIQueryLogSwitch(t *testing.T) {
	u, h := newTestUI(t)
	if w := do(h, "POST", "/api/querylog", `{"off":true}`); w.Code != http.StatusConflict {
		t.Errorf("without querylog: %d, want 409", w.Code)
	}
	u.na.qlog = newQueryLog(time.Hour)
	u.na.qlog.dir = t.TempDir()
	for _, bad := range []string{`{"minutes":-1}`, `{"minutes":100000}`, `{"minutes":5,"off":true}`, `x`} {
		if w := do(h, "POST", "/api/querylog", bad); w.Code != 400 {
			t.Errorf("%s: %d, want 400", bad, w.Code)
		}
	}
	stats := func() statsResponse {
		var st statsResponse
		json.Unmarshal(do(h, "GET", "/api/stats?range=1h", "").Body.Bytes(), &st)
		return st
	}
	if w := do(h, "POST", "/api/querylog", `{"minutes":30}`); w.Code != 200 {
		t.Fatalf("pause: %d %s", w.Code, w.Body)
	}
	if st := stats(); st.Off || st.PausedUntil == nil || time.Until(*st.PausedUntil) < 29*time.Minute {
		t.Errorf("after pausing: off %v, paused until %v", st.Off, st.PausedUntil)
	}
	do(h, "POST", "/api/querylog", `{"off":true}`)
	if st := stats(); !st.Off || st.PausedUntil != nil {
		t.Errorf("after turning off: off %v, paused until %v", st.Off, st.PausedUntil)
	}
	data, _ := os.ReadFile(filepath.Join(u.dir, settingsFile))
	if !strings.Contains(string(data), `"querylog_off": true`) {
		t.Errorf("not saved: %s", data)
	}
	do(h, "POST", "/api/querylog", `{}`)
	if st := stats(); st.Off || st.PausedUntil != nil || !u.na.qlog.logging() {
		t.Errorf("after turning on: off %v, paused until %v", st.Off, st.PausedUntil)
	}
}

// The log and its summaries are private to CoreDNS and its group.
func TestQueryLogFileModes(t *testing.T) {
	l := startLog(t)
	l.add(queryEntry{at: time.Now().UnixNano(), name: "a."})
	l.stop()
	sums, _ := filepath.Glob(filepath.Join(l.dir, "sum", "*.json"))
	logs, _ := filepath.Glob(filepath.Join(l.dir, "*"+segmentExt))
	if len(sums) != 1 || len(logs) != 1 {
		t.Fatalf("files %v %v", sums, logs)
	}
	// Others get no access; the umask may take away more.
	for _, f := range append(sums, logs...) {
		if fi, _ := os.Stat(f); fi.Mode().Perm()&0o007 != 0 || fi.Mode().Perm()&^0o640 != 0 {
			t.Errorf("%s: mode %v, want at most 0640", filepath.Base(f), fi.Mode().Perm())
		}
	}
	for _, d := range []string{l.dir, filepath.Join(l.dir, "sum")} {
		if fi, _ := os.Stat(d); fi.Mode().Perm()&0o007 != 0 || fi.Mode().Perm()&^0o750 != 0 {
			t.Errorf("%s: mode %v, want at most 0750", d, fi.Mode().Perm())
		}
	}
}

func TestQueryLogExclude(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	na.qlog = newQueryLog(time.Hour)
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))
	logged := func() bool {
		req := new(dns.Msg).SetQuestion("www.example.", dns.TypeA)
		na.ServeDNS(context.Background(), dnstest.NewRecorder(&test.ResponseWriter{}), req) // from 10.240.0.1
		n := len(na.qlog.ch)
		for len(na.qlog.ch) > 0 {
			<-na.qlog.ch
		}
		return n == 1
	}
	sc, _ := parseClients([]string{"192.168.1.50 # guest"}, false)
	na.qlog.exclude.Store(sc)
	if !logged() {
		t.Error("a client not on the list was not logged")
	}
	sc, _ = parseClients([]string{"10.240.0.0/16 # guests"}, false)
	na.qlog.exclude.Store(sc)
	if logged() {
		t.Error("a client on the list was logged")
	}
	if notes := na.clientNotes(); len(notes) != 0 {
		t.Errorf("notes %v, want none from a subnet", notes)
	}

	// Kept out of Recently blocked too, unlike other clients.
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("ads.example\n"), 0o644)
	na.FromDir(dir)
	na.recent = newRecentLog(10)
	block := func() {
		req := new(dns.Msg).SetQuestion("ads.example.", dns.TypeA)
		na.ServeDNS(context.Background(), dnstest.NewRecorder(&test.ResponseWriter{}), req)
	}
	block()
	if got, _, _ := na.recent.since(0); len(got) != 0 {
		t.Errorf("recent %v, want nothing from a client not to log", got)
	}
	sc, _ = parseClients([]string{"192.168.1.50"}, false)
	na.qlog.exclude.Store(sc)
	block()
	if got, _, _ := na.recent.since(0); len(got) != 1 {
		t.Errorf("recent %v, want the query of a logged client", got)
	}
	for len(na.qlog.ch) > 0 {
		<-na.qlog.ch
	}
	sc, _ = parseClients([]string{"10.240.0.0/16 # guests"}, false)
	na.qlog.exclude.Store(sc)

	// Saved and read back after a restart.
	na.saveSettings(dir)
	fresh := &NoAds{qlog: newQueryLog(time.Hour)}
	fresh.loadSettings(dir)
	if got := fresh.qlog.exclude.Load(); got == nil || len(got.Clients) != 1 || got.Clients[0] != "10.240.0.0/16 # guests" {
		t.Errorf("after a restart: %+v", got)
	}
}

func TestQueryLogDeleteHistory(t *testing.T) {
	l := startLog(t)
	old := time.Now().Add(-2 * time.Hour)
	os.WriteFile(filepath.Join(l.dir, old.UTC().Format(segmentLayout)+segmentExt), []byte("x"), 0o640)
	os.WriteFile(l.sumPath(old.Truncate(time.Hour)), []byte("{}"), 0o640)
	os.WriteFile(filepath.Join(l.dir, "sum", "notes.txt"), nil, 0o640) // not ours
	os.WriteFile(filepath.Join(l.dir, "sum", "."+old.UTC().Format(sumLayout)+".json-123"), []byte("{}"), 0o600)
	now := time.Now()
	for range 3 {
		l.add(queryEntry{at: now.UnixNano(), name: "before.example."})
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		l.mu.Lock()
		n := int64(0)
		if l.cur != nil {
			n = l.cur.Domains["before.example"]
		}
		l.mu.Unlock()
		if n == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorded %d, want 3 before delete", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st, _ := l.stats("1h", now); st.Total != 3 {
		t.Fatalf("total %d, want 3", st.Total)
	}

	if err := l.deleteHistory(); err != nil {
		t.Fatal(err)
	}
	if st, _ := l.stats("1h", now); st.Total != 0 {
		t.Errorf("total %d right after deleting, want 0 (no cached stats)", st.Total)
	}
	l.add(queryEntry{at: now.UnixNano(), name: "after.example."})
	l.stop()

	lines := readSegments(t, l.dir)
	if len(lines) != 1 || lines[0]["name"] != "after.example" {
		t.Errorf("lines %v, want only the query after deleting", lines)
	}
	sums, _ := filepath.Glob(filepath.Join(l.dir, "sum", "*"))
	if len(sums) != 2 { // this hour's summary, saved on stop, and notes.txt
		t.Errorf("summaries %v", sums)
	}
	s, _ := l.loadSum(now.Truncate(time.Hour))
	if s == nil || s.Domains["before.example"] != 0 || s.Domains["after.example"] != 1 {
		t.Errorf("summary %+v, want only the query after deleting", s)
	}

	// With the writer stopped, the files are deleted directly.
	if err := l.deleteHistory(); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(l.dir, "*"+segmentExt)); len(left) != 0 {
		t.Errorf("left %v", left)
	}
}

func TestUIQueryLogSettings(t *testing.T) {
	u, h := newTestUI(t)
	for _, p := range []string{"/api/querylog/exclude", "/api/querylog/aliases", "/api/querylog/delete"} {
		method := "POST"
		if strings.HasSuffix(p, "exclude") || strings.HasSuffix(p, "aliases") {
			method = "PUT"
		}
		if w := do(h, method, p, `{"clients":[],"aliases":[]}`); w.Code != http.StatusConflict {
			t.Errorf("%s without querylog: %d, want 409", p, w.Code)
		}
	}
	u.na.qlog = newQueryLog(time.Hour)
	u.na.qlog.dir = t.TempDir()
	if w := do(h, "PUT", "/api/querylog/exclude", `{"clients":["not an ip"]}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad client: %d, want 422", w.Code)
	}
	if w := do(h, "PUT", "/api/querylog/exclude", `{"clients":["192.168.1.50 # guest", ""]}`); w.Code != 200 {
		t.Fatalf("set: %d %s", w.Code, w.Body)
	}
	var st statsResponse
	json.Unmarshal(do(h, "GET", "/api/stats?range=1h", "").Body.Bytes(), &st)
	if len(st.Exclude) != 1 || st.Exclude[0] != "192.168.1.50 # guest" {
		t.Errorf("exclude %v", st.Exclude)
	}
	if u.na.clientNotes()["192.168.1.50"] != "guest" {
		t.Error("the note of a client not logged is not shown for its older queries")
	}
	do(h, "PUT", "/api/querylog/exclude", `{"clients":["  "]}`)
	if u.na.qlog.exclude.Load() != nil {
		t.Error("blank list did not clear it")
	}

	if w := do(h, "PUT", "/api/querylog/aliases", `{"aliases":["not an ip"]}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad alias: %d, want 422", w.Code)
	}
	if w := do(h, "PUT", "/api/querylog/aliases", `{"aliases":["192.168.1.50 Living room TV", ""]}`); w.Code != 200 {
		t.Fatalf("set alias: %d %s", w.Code, w.Body)
	}
	json.Unmarshal(do(h, "GET", "/api/stats?range=1h", "").Body.Bytes(), &st)
	if len(st.Aliases) != 1 || st.Aliases[0] != "192.168.1.50 Living room TV" {
		t.Errorf("aliases %v", st.Aliases)
	}
	if u.na.clientAliases()["192.168.1.50"] != "Living room TV" {
		t.Errorf("clientAliases = %v", u.na.clientAliases())
	}

	// Verify persistence in sources.json
	fresh := &NoAds{}
	fresh.loadSettings(u.dir)
	if fresh.clientAliases()["192.168.1.50"] != "Living room TV" {
		t.Errorf("fresh loadSettings did not load alias: %v", fresh.clientAliases())
	}

	// Verify /api/recent gets alias attached
	u.na.recent.add("blocked.test.", "", dns.TypeA, &net.UDPAddr{IP: net.ParseIP("192.168.1.50")}, "lists")
	var recResp struct {
		Entries []recentEntry `json:"entries"`
	}
	json.Unmarshal(do(h, "GET", "/api/recent", "").Body.Bytes(), &recResp)
	if len(recResp.Entries) != 1 || recResp.Entries[0].Alias != "Living room TV" {
		t.Errorf("recent entries: %+v", recResp.Entries)
	}

	// Clearing aliases with blank list
	do(h, "PUT", "/api/querylog/aliases", `{"aliases":["  "]}`)
	if u.na.reg().aliases.Load() != nil {
		t.Error("blank alias list did not clear it")
	}

	u.na.recent.add("ads.example.com.", "", dns.TypeA, nil, "lists")
	if w := do(h, "POST", "/api/querylog/delete", ""); w.Code != 200 {
		t.Errorf("delete: %d %s", w.Code, w.Body)
	}
	if got, _, _ := u.na.recent.since(0); len(got) != 0 {
		t.Errorf("recent %v after deleting the history, want none", got)
	}
}

func TestDurQuantile(t *testing.T) {
	var h [len(durBounds) + 1]int64
	if got := durQuantile(&h, 0.5); got != 0 {
		t.Errorf("empty: %v, want 0", got)
	}
	h[0] = 1
	h[len(durBounds)] = 99 // over 5 s
	if got := durQuantile(&h, 0.95); got != 5000 {
		t.Errorf("p95 in the open range: %v, want 5000", got)
	}
	if got := durQuantile(&h, 0.005); got != 0.025 {
		t.Errorf("p0.5 = %v, want 0.025", got)
	}
}

func TestQueryLogStatsOldHours(t *testing.T) {
	l := newQueryLog(24 * time.Hour)
	l.dir = t.TempDir()
	now := time.Date(2026, 10, 29, 14, 20, 0, 0, time.UTC)
	l.cur = newHourSum(now.Truncate(time.Hour))
	l.cur.DurMsSum, l.cur.DurCount = 30, 10 // counted before DurHist
	st, _ := l.stats("1h", now)
	if st.MedianMs != 3 || st.P95Ms != 0 {
		t.Errorf("median %v, p95 %v, want the average 3 and no p95", st.MedianMs, st.P95Ms)
	}
}

// A range already cached is served while another range is computed.
func TestQueryLogStatsCacheWhileBuilding(t *testing.T) {
	l := newQueryLog(30 * 24 * time.Hour)
	l.dir = t.TempDir()
	now := time.Now()
	if _, ok := l.stats("1h", now); !ok {
		t.Fatal("1h: not a range")
	}

	l.buildMu.Lock() // a long computation is running
	done := make(chan struct{})
	go func() {
		l.stats("1h", now)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a cached range waited for another computation")
	}
	l.buildMu.Unlock()
}
