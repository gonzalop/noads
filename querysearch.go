package noads

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	searchPage = 100
	// searchBudget bounds the reading one request does. A search for
	// something rare stops there and returns a cursor to go on from, so it
	// does not keep a small machine busy.
	searchBudget = time.Second
)

// logLine is a query as the log has it.
type logLine struct {
	Time   time.Time `json:"time"`
	Client string    `json:"client"`
	Alias  string    `json:"alias,omitempty"` // friendly name configured in client aliases
	Note   string    `json:"note,omitempty"`  // the client's note, added by the UI
	Name   string    `json:"name"`
	Type   string    `json:"type"`
	Rcode  any       `json:"rcode"` // a name, or a number without one
	Result string    `json:"result"`
	Source string    `json:"source,omitempty"`
	Via    string    `json:"via,omitempty"`
	MS     float64   `json:"ms"`
}

type searchQuery struct {
	Name   string // part of the name, lowercase
	Client string // an address, as netip.Addr.String gives it
	Result string // "", "blocked" (blocked or cname), or another result name
	Before string // cursor from a previous search
}

type searchResult struct {
	Enabled bool      `json:"enabled"`
	Entries []logLine `json:"entries"` // newest first
	// Next is the cursor for older entries; empty when there are none.
	Next string `json:"next"`
	// Through is how far back the search read when it stopped at a file
	// boundary: the start of the last file read. It is unset when the
	// page filled up inside a file, or when every file was read.
	Through *time.Time `json:"through,omitempty"`
}

// segment is a log file, ordered by when it was started.
type segment struct {
	name string
	t    time.Time
	n    int // the -N suffix of a file started in the same second as another
}

func (a segment) before(b segment) bool {
	if !a.t.Equal(b.t) {
		return a.t.Before(b.t)
	}
	return a.n < b.n
}

func parseSegment(name string) (segment, bool) {
	rest, ok := strings.CutSuffix(name, segmentExt)
	if !ok || len(rest) < len(segmentLayout) {
		return segment{}, false
	}
	t, err := time.Parse(segmentLayout, rest[:len(segmentLayout)])
	if err != nil {
		return segment{}, false
	}
	s := segment{name: name, t: t}
	if suffix := rest[len(segmentLayout):]; suffix != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(suffix, "-"))
		if err != nil || !strings.HasPrefix(suffix, "-") || n < 1 {
			return segment{}, false
		}
		s.n = n
	}
	return s, true
}

// segments lists the log files, newest first.
func (l *queryLog) segments() ([]segment, error) {
	ents, err := os.ReadDir(l.dir)
	if err != nil {
		return nil, err
	}
	var out []segment
	for _, e := range ents {
		if s, ok := parseSegment(e.Name()); ok && e.Type().IsRegular() {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[j].before(out[i]) })
	return out, nil
}

var errBadCursor = errors.New("invalid cursor")

// parseCursor reads "<file>" (the whole file) or "<file>:<lines>" (its
// first lines only).
func parseCursor(c string) (segment, int, error) {
	name, lines, hasLines := strings.Cut(c, ":")
	s, ok := parseSegment(name)
	if !ok {
		return segment{}, 0, errBadCursor
	}
	n := -1
	if hasLines {
		var err error
		if n, err = strconv.Atoi(lines); err != nil || n < 0 {
			return segment{}, 0, errBadCursor
		}
	}
	return s, n, nil
}

// search returns up to searchPage queries matching q, newest first. The
// file being written has its last few seconds still in memory.
func (l *queryLog) search(q searchQuery, deadline time.Time) (searchResult, error) {
	res := searchResult{Enabled: true, Entries: []logLine{}}
	segs, err := l.segments()
	if err != nil {
		return res, err
	}
	limit := -1 // lines of the first file to read; -1 for all
	if q.Before != "" {
		cur, n, err := parseCursor(q.Before)
		if err != nil {
			return res, err
		}
		// Files deleted since are older than the rest, so the search
		// goes on from the first one older than the cursor.
		i := sort.Search(len(segs), func(i int) bool { return !cur.before(segs[i]) })
		segs = segs[i:]
		if len(segs) > 0 && segs[0].name == cur.name {
			limit = n
		}
	}
	m := newMatcher(q)
	var sr segmentReader
	for i, s := range segs {
		need := searchPage - len(res.Entries)
		lines, more, err := l.searchFile(&sr, s.name, limit, m, need)
		if err != nil {
			log.Warningf("Query log: %v", err)
		}
		res.Entries = append(res.Entries, lines...)
		if more >= 0 {
			res.Next = s.name + ":" + strconv.Itoa(more)
			return res, nil
		}
		limit = -1
		if i+1 < len(segs) && (len(res.Entries) == searchPage || time.Now().After(deadline)) {
			res.Next = segs[i+1].name
			res.Through = &s.t
			return res, nil
		}
	}
	return res, nil
}

// searchFile returns the last need matching lines among the first limit
// lines of file (all of them for -1), newest first. more is the number of
// lines before the oldest one returned if earlier lines match too, else -1.
func (l *queryLog) searchFile(sr *segmentReader, file string, limit int, m *matcher, need int) (out []logLine, more int, err error) {
	more = -1
	f, err := os.Open(filepath.Join(l.dir, file))
	if err != nil {
		return nil, more, err
	}
	defer f.Close()
	zr, err := sr.reset(f)
	if err != nil {
		return nil, more, err
	}
	// The last need matches, in a ring, with their line numbers.
	type hit struct {
		line []byte
		n    int
	}
	ring := make([]hit, need)
	found := 0
	sc := bufio.NewScanner(zr)
	sc.Buffer(sr.scanBuf[:], bufio.MaxScanTokenSize)
	for n := 0; (limit < 0 || n < limit) && sc.Scan(); n++ {
		line := sc.Bytes()
		if !m.match(line) {
			continue
		}
		h := &ring[found%need]
		h.line, h.n = append(h.line[:0], line...), n
		found++
	}
	// The file being written ends in the middle of a gzip stream.
	if err := sc.Err(); err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		log.Warningf("Query log: %s: %v", file, err)
	}
	kept := min(found, need)
	for i := range kept {
		h := ring[(found-1-i)%need]
		var e logLine
		if err := json.Unmarshal(h.line, &e); err != nil {
			continue
		}
		out = append(out, e)
	}
	if found > need {
		more = ring[found%need].n // the oldest kept
	}
	return out, more, nil
}

// segmentReader decompresses log files one after another. A search can
// read hundreds of them, so it reuses its buffers and decompressor rather
// than allocate about 100 KB per file.
type segmentReader struct {
	br      *bufio.Reader
	zr      *gzip.Reader
	scanBuf [4096]byte // the scanner's starting buffer; lines are shorter
}

// reset starts reading f.
func (sr *segmentReader) reset(f io.Reader) (io.Reader, error) {
	if sr.br == nil {
		sr.br = bufio.NewReaderSize(f, 64<<10)
	} else {
		sr.br.Reset(f)
	}
	if sr.zr == nil {
		zr, err := gzip.NewReader(sr.br)
		if err != nil {
			return nil, err
		}
		sr.zr = zr
		return zr, nil
	}
	return sr.zr, sr.zr.Reset(sr.br)
}

// matcher checks lines without decoding them; only returned lines are.
type matcher struct {
	name   []byte
	client []byte
	result [][]byte
}

func newMatcher(q searchQuery) *matcher {
	m := &matcher{}
	if q.Name != "" {
		m.name = []byte(q.Name)
	}
	if q.Client != "" {
		m.client = []byte(`"client":"` + q.Client + `"`)
	}
	switch q.Result {
	case "":
	case "blocked":
		m.result = [][]byte{[]byte(`"result":"blocked"`), []byte(`"result":"cname"`)}
	default:
		m.result = [][]byte{[]byte(`"result":"` + q.Result + `"`)}
	}
	return m
}

func (m *matcher) match(line []byte) bool {
	if len(line) == 0 || line[0] != '{' {
		return false
	}
	if m.client != nil && !bytes.Contains(line, m.client) {
		return false
	}
	if m.result != nil {
		ok := false
		for _, r := range m.result {
			ok = ok || bytes.Contains(line, r)
		}
		if !ok {
			return false
		}
	}
	if m.name != nil {
		// Only the name field: the value up to its closing quote.
		_, v, found := bytes.Cut(line, []byte(`"name":"`))
		if end := bytes.IndexByte(v, '"'); found && end >= 0 {
			v = v[:end]
		}
		if !found || !bytes.Contains(v, m.name) {
			return false
		}
	}
	return true
}

// searchResults are the result filters the UI offers.
var searchResults = map[string]bool{"": true, "blocked": true, "forwarded": true, "allowed": true, "signal": true, "safesearch": true}
