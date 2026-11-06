package noads

import (
	"encoding/json/v2"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// writeLog writes n queries a minute apart from start: every third one
// blocked, clients .1 and .2 taking turns. The last file is left open,
// flushed but without its gzip trailer, as while CoreDNS runs.
func writeLog(t *testing.T, start time.Time, n int) (*queryLog, *logWriter) {
	t.Helper()
	l := newQueryLog(30 * 24 * time.Hour)
	l.dir = t.TempDir()
	os.Mkdir(filepath.Join(l.dir, "sum"), 0o750)
	w := &logWriter{l: l}
	w.startHour(start.Truncate(time.Hour))
	for i := range n {
		e := queryEntry{
			at:     start.Add(time.Duration(i) * time.Minute).UnixNano(),
			name:   fmt.Sprintf("q%d.example.", i),
			qtype:  dns.TypeA,
			client: netip.AddrFrom4([4]byte{192, 168, 1, byte(1 + i%2)}),
		}
		if i%3 == 0 {
			e.result, e.by = resBlocked, "lists"
		}
		w.record(e)
	}
	w.flush()
	t.Cleanup(w.closeSegment)
	return l, w
}

func names(r searchResult) []string {
	out := []string{}
	for _, e := range r.Entries {
		out = append(out, e.Name)
	}
	return out
}

func TestSearchPages(t *testing.T) {
	start := time.Now().Truncate(time.Hour).Add(-3 * time.Hour)
	l, _ := writeLog(t, start, 250) // about four files
	if segs, _ := l.segments(); len(segs) != 5 {
		t.Fatalf("%d files, want one per hour", len(segs))
	}
	far := time.Now().Add(time.Minute)

	var all []string
	cursor := ""
	for page := 0; ; page++ {
		r, err := l.search(searchQuery{Before: cursor}, far)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Entries) != searchPage && r.Next != "" {
			t.Errorf("page %d: %d entries with more to come", page, len(r.Entries))
		}
		all = append(all, names(r)...)
		if cursor = r.Next; cursor == "" || page > 5 {
			break
		}
	}
	if len(all) != 250 || all[0] != "q249.example" || all[249] != "q0.example" {
		t.Fatalf("%d entries from %v to %v, want all 250 newest first", len(all), all[0], all[len(all)-1])
	}
	seen := map[string]bool{}
	for _, n := range all {
		if seen[n] {
			t.Fatalf("%s twice", n)
		}
		seen[n] = true
	}
}

func TestSearchFilters(t *testing.T) {
	l, _ := writeLog(t, time.Now().Add(-30*time.Minute), 30)
	far := time.Now().Add(time.Minute)
	tests := []struct {
		q    searchQuery
		want int
	}{
		{searchQuery{Result: "blocked"}, 10},
		{searchQuery{Client: "192.168.1.2"}, 15},
		{searchQuery{Client: "192.168.1.2", Result: "blocked"}, 5},
		{searchQuery{Name: "q2"}, 1 + 10}, // q2, q20-q29
		{searchQuery{Name: "lists"}, 0},   // a source, not a name
		{searchQuery{Name: "example"}, 30},
		{searchQuery{Result: "allowed"}, 0},
	}
	for _, tc := range tests {
		r, err := l.search(tc.q, far)
		if err != nil || len(r.Entries) != tc.want || r.Next != "" {
			t.Errorf("%+v: %d entries, next %q, err %v; want %d", tc.q, len(r.Entries), r.Next, err, tc.want)
		}
	}
	r, _ := l.search(searchQuery{Result: "blocked"}, far)
	e := r.Entries[0]
	if e.Name != "q27.example" || e.Result != "blocked" || e.Source != "lists" || e.Client != "192.168.1.2" || e.Type != "A" || e.Rcode != "NOERROR" {
		t.Errorf("first entry %+v", e)
	}
}

// A search that reads too long stops at a file boundary with a cursor.
func TestSearchBudget(t *testing.T) {
	l, _ := writeLog(t, time.Now().Truncate(time.Hour).Add(-2*time.Hour), 150)
	r, err := l.search(searchQuery{Name: "nothing"}, time.Now().Add(-time.Second))
	if err != nil || len(r.Entries) != 0 || r.Next == "" {
		t.Fatalf("%d entries, next %q, err %v; want none and a cursor", len(r.Entries), r.Next, err)
	}
	segs, _ := l.segments()
	if r.Next != segs[1].name || r.Through == nil || !r.Through.Equal(segs[0].t) {
		t.Errorf("next %q through %v, want %q through %v", r.Next, r.Through, segs[1].name, segs[0].t)
	}
	// A page that fills up inside a file has not read the file's start.
	r, _ = l.search(searchQuery{}, time.Now().Add(time.Minute))
	if len(r.Entries) != searchPage || r.Next == "" || r.Through != nil {
		t.Errorf("full page: %d entries, next %q, through %v; want no through", len(r.Entries), r.Next, r.Through)
	}
}

func TestSearchCursor(t *testing.T) {
	l, _ := writeLog(t, time.Now().Add(-10*time.Minute), 5)
	far := time.Now().Add(time.Minute)
	for _, c := range []string{"x", "../../etc/passwd", "2026-10-29T14-05-12Z.jsonl.gz:-1", "2026-10-29T14-05-12Z.jsonl.gz:x", "2026-10-29T14-05-12Z-0.jsonl.gz"} {
		if _, err := l.search(searchQuery{Before: c}, far); err != errBadCursor {
			t.Errorf("cursor %q: %v, want errBadCursor", c, err)
		}
	}
	// A cursor whose file was deleted goes on with older files.
	r, err := l.search(searchQuery{Before: time.Now().Add(time.Hour).UTC().Format(segmentLayout) + segmentExt}, far)
	if err != nil || len(r.Entries) != 5 {
		t.Errorf("cursor after every file: %d entries, %v; want 5", len(r.Entries), err)
	}
	r, _ = l.search(searchQuery{Before: "2000-01-01T00-00-00Z" + segmentExt}, far)
	if len(r.Entries) != 0 || r.Next != "" {
		t.Errorf("cursor before every file: %v", names(r))
	}
}

func TestSegmentOrder(t *testing.T) {
	a, _ := parseSegment("2026-10-29T14-05-12Z" + segmentExt)
	b, _ := parseSegment("2026-10-29T14-05-12Z-1" + segmentExt)
	c, _ := parseSegment("2026-10-29T14-05-12Z-2" + segmentExt)
	d, _ := parseSegment("2026-10-29T15-00-00Z" + segmentExt)
	if !a.before(b) || !b.before(c) || !c.before(d) || d.before(a) {
		t.Error("files of the same second are not ordered by their suffix")
	}
}

func TestUIQueries(t *testing.T) {
	u, h := newTestUI(t)
	var off searchResult
	json.Unmarshal(do(h, "GET", "/api/queries", "").Body.Bytes(), &off)
	if off.Enabled || off.Entries == nil {
		t.Errorf("without querylog: %+v, want enabled false and no entries", off)
	}
	u.na.qlog, _ = writeLog(t, time.Now().Add(-10*time.Minute), 6)
	sc, _ := parseClients([]string{"192.168.1.2 # tablet"}, false)
	u.na.reg().get(firstListID).scope.Store(sc)

	for _, bad := range []string{"client=tablet", "result=nope", "before=x"} {
		if w := do(h, "GET", "/api/queries?"+bad, ""); w.Code != 400 {
			t.Errorf("%s: %d, want 400", bad, w.Code)
		}
	}
	var r searchResult
	json.Unmarshal(do(h, "GET", "/api/queries?client=::ffff:192.168.1.2&name=Q5.Example.", "").Body.Bytes(), &r)
	if len(r.Entries) != 1 || r.Entries[0].Name != "q5.example" || r.Entries[0].Note != "tablet" {
		t.Errorf("entries %+v, want q5.example from the tablet", r.Entries)
	}

	// Alias allows searching by alias name directly
	al, _ := parseAliases([]string{"192.168.1.2 tablet"})
	u.na.reg().aliases.Store(al)
	r = searchResult{}
	json.Unmarshal(do(h, "GET", "/api/queries?client=tablet&name=Q5.Example.", "").Body.Bytes(), &r)
	if len(r.Entries) != 1 || r.Entries[0].Name != "q5.example" {
		t.Errorf("search by alias name: %+v", r.Entries)
	}

	// Test CSV export format
	w := do(h, "GET", "/api/queries?format=csv", "")
	if w.Code != 200 {
		t.Fatalf("queries CSV: got %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("content-type = %q, want text/csv", ct)
	}
	csvBody := w.Body.String()
	if !strings.Contains(csvBody, "Time,Domain,Type,Client") || !strings.Contains(csvBody, "q5.example") {
		t.Errorf("unexpected CSV content: %q", csvBody)
	}
}
