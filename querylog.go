package noads

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gonzalop/noads/internal/atomicfile"
	"github.com/miekg/dns"
)

// The query log records every query noads sees: one JSON line per query in
// gzip files under <dir>/querylog (a new file every hour), and per-hour
// summaries (queries and blocks per minute, top domains, blocked domains
// and clients) in <dir>/querylog/sum, which the Queries tab reads.
//
// ServeDNS only puts an entry on a buffered channel and never waits: if the
// writer falls behind, entries are dropped and counted. The writer
// compresses as it goes and flushes every few seconds without fsync, so a
// slow disk sees a small write now and then, and a crash loses at most the
// last few seconds.

const (
	queryLogQueue       = 16384 // entries waiting for the writer
	queryLogFlush       = 5 * time.Second
	queryLogSaveSum     = 5 * time.Minute // how often the current hour's summary is saved
	defaultQueryLogKeep = 14 * 24 * time.Hour

	sumMaxKeys = 20000 // distinct domains, blocked domains or clients counted per hour
	sumKeepTop = 100   // entries of each list kept in a saved summary
	statsTop   = 15    // entries of each list in a stats response

	segmentLayout = "2006-01-02T15-04-05Z" // UTC time of the first entry
	sumLayout     = "2006-01-02T15Z"       // UTC hour
	segmentExt    = ".jsonl.gz"
)

type queryResult uint8

const (
	resForwarded  queryResult = iota // passed on to the next plugin
	resAllowed                       // passed on because the allowlist has it
	resBlocked                       // blocked by name
	resCNAME                         // blocked because a CNAME in the answer is
	resSignal                        // NXDOMAIN for a DoH or Private Relay signal name
	resSafeSearch                    // rewritten to SafeSearch VIP
)

var resultNames = [...]string{"forwarded", "allowed", "blocked", "cname", "signal", "safesearch"}

func (r queryResult) String() string { return resultNames[r] }

func (r queryResult) blocked() bool { return r == resBlocked || r == resCNAME }

// queryEntry is one logged query. ServeDNS fills it and the writer
// formats it, so the DNS path does no formatting.
type queryEntry struct {
	at     int64 // unix nanoseconds when the query arrived
	dur    time.Duration
	name   string
	by     string // id of the source that blocked it
	via    string // CNAME target that was blocked
	client netip.Addr
	qtype  uint16
	rcode  int
	result queryResult
}

// queryWriter records the rcode of the answer and, through block, why
// it was given.
type queryWriter struct {
	dns.ResponseWriter
	wrote   bool
	rcode   int
	result  queryResult
	by, via string
}

func (qw *queryWriter) WriteMsg(m *dns.Msg) error {
	if !qw.wrote && m != nil {
		qw.wrote, qw.rcode = true, m.Rcode
	}
	return qw.ResponseWriter.WriteMsg(m)
}

func (qw *queryWriter) Write(b []byte) (int, error) {
	if !qw.wrote && len(b) >= 4 {
		qw.wrote, qw.rcode = true, int(b[3]&0xf)
	}
	return qw.ResponseWriter.Write(b)
}

type queryLog struct {
	dir     string       // <data dir>/querylog
	keep    atomic.Int64 // how long files are kept; from the newest Corefile
	ch      chan queryEntry
	dropped atomic.Int64 // since CoreDNS started

	// Turned off or paused from the web UI, and saved in sources.json.
	off         atomic.Bool  // until turned on again
	pausedUntil atomic.Int64 // unix nanoseconds; 0 when not paused
	// exclude are the clients whose queries are not logged; nil for none.
	exclude atomic.Pointer[clientScope]

	clearCh chan chan error // asks the writer to delete the history

	mu   sync.Mutex // guards cur, quit and done
	cur  *hourSum   // the hour being counted; nil while stopped
	quit chan struct{}
	done chan struct{}

	life sync.Mutex // serializes acquire and release
	refs int        // instances using the log, guarded by life

	buildMu  sync.Mutex // one stats computation at a time
	statsMu  sync.Mutex // guards cache and statsGen; never held while computing
	cache    map[string]cachedStats
	statsGen int // bumped when the history is deleted, so older results are not cached
}

// queryLogs holds one query log per directory. Instances share it, so a
// Corefile reload hands the queue and the writer to the new instance
// instead of stopping them (queries answered meanwhile would be lost), and
// server blocks using the same directory write one log.
var queryLogs = struct {
	sync.Mutex
	m map[string]*queryLog
}{m: map[string]*queryLog{}}

func sharedQueryLog(dir string) *queryLog {
	dir = filepath.Clean(dir)
	queryLogs.Lock()
	defer queryLogs.Unlock()
	l := queryLogs.m[dir]
	if l == nil {
		l = newQueryLog(defaultQueryLogKeep)
		l.dir = dir
		queryLogs.m[dir] = l
	}
	return l
}

// acquire starts l for an instance, unless it is already running. On a
// reload the new instance acquires l before the old one releases it, so
// the writer keeps running, and a writer that could not start (say, its
// directory could not be made) is tried again.
func (l *queryLog) acquire(keep time.Duration) {
	l.life.Lock()
	defer l.life.Unlock()
	if time.Duration(l.keep.Swap(int64(keep))) != keep {
		l.statsMu.Lock()
		clear(l.cache)
		l.statsGen++
		l.statsMu.Unlock()
	}
	l.refs++
	l.start()
}

// release stops l when the last instance using it is gone.
func (l *queryLog) release() {
	l.life.Lock()
	defer l.life.Unlock()
	if l.refs--; l.refs == 0 {
		l.stop()
	}
}

type cachedStats struct {
	at   time.Time
	resp statsResponse
}

func newQueryLog(keep time.Duration) *queryLog {
	l := &queryLog{ch: make(chan queryEntry, queryLogQueue), clearCh: make(chan chan error), cache: map[string]cachedStats{}}
	l.keep.Store(int64(keep))
	return l
}

// logging reports whether queries are logged now.
func (l *queryLog) logging() bool {
	if l.off.Load() {
		return false
	}
	p := l.pausedUntil.Load()
	return p == 0 || time.Now().UnixNano() >= p
}

// logs reports whether the queries of client are logged now.
func (l *queryLog) logs(client netip.Addr) bool {
	if !l.logging() {
		return false
	}
	return !l.excluded(client)
}

// excluded reports whether client is on the list of clients not to log.
func (l *queryLog) excluded(client netip.Addr) bool {
	sc := l.exclude.Load()
	return sc != nil && sc.applies(client)
}

// pauseEnd returns when the pause ends, or the zero time if not paused.
func (l *queryLog) pauseEnd() time.Time {
	p := l.pausedUntil.Load()
	if p == 0 || time.Now().UnixNano() >= p {
		return time.Time{}
	}
	return time.Unix(0, p)
}

// add queues e for the writer, or drops it if the queue is full.
func (l *queryLog) add(e queryEntry) {
	select {
	case l.ch <- e:
	default:
		l.dropped.Add(1)
		queryLogDropped.Inc()
	}
}

// start starts the writer. A directory that cannot be created leaves the
// log off (queries are then dropped and counted) rather than stop CoreDNS.
func (l *queryLog) start() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.quit != nil {
		return
	}
	if err := os.MkdirAll(filepath.Join(l.dir, "sum"), 0o750); err != nil {
		log.Errorf("Query log not started: %v", err)
		return
	}
	l.quit, l.done = make(chan struct{}), make(chan struct{})
	w := &logWriter{l: l}
	go w.run(l.quit, l.done)
}

// stop writes out what is queued, closes the file and saves the summary.
func (l *queryLog) stop() {
	l.mu.Lock()
	quit, done := l.quit, l.done
	l.quit, l.done = nil, nil
	l.mu.Unlock()
	if quit != nil {
		close(quit)
		<-done
	}
}

func (na *NoAds) hasQueryLog() bool { return na.qlog != nil }

func (na *NoAds) queryLogStats(rng string, now time.Time) (statsResponse, bool, bool) {
	if na.qlog == nil {
		return statsResponse{}, false, true
	}
	st, ok := na.qlog.stats(rng, now)
	if !ok {
		return statsResponse{}, true, false
	}
	notes := na.clientNotes()
	for i := range st.TopClients {
		st.TopClients[i].Note = notes[st.TopClients[i].Name]
		st.TopClients[i].Alias = na.resolveClientName(st.TopClients[i].Name)
	}
	st.Exclude = []string{}
	if sc := na.qlog.exclude.Load(); sc != nil {
		st.Exclude = sc.Clients
	}
	st.Aliases = []string{}
	if al := na.reg().aliases.Load(); al != nil {
		st.Aliases = al.lines
	}
	st.Off = na.qlog.off.Load()
	if t := na.qlog.pauseEnd(); !t.IsZero() {
		st.PausedUntil = &t
	}
	return st, true, true
}

func (na *NoAds) searchQueries(q searchQuery, deadline time.Time) (searchResult, error) {
	if na.qlog == nil {
		return searchResult{Entries: []logLine{}}, nil
	}
	res, err := na.qlog.search(q, deadline)
	if err != nil {
		return res, err
	}
	notes := na.clientNotes()
	for i := range res.Entries {
		res.Entries[i].Note = notes[res.Entries[i].Client]
		res.Entries[i].Alias = na.resolveClientName(res.Entries[i].Client)
	}
	return res, nil
}

func (na *NoAds) deleteQueryHistory() error {
	if na.qlog != nil {
		if err := na.qlog.deleteHistory(); err != nil {
			return err
		}
	}
	na.clearRecent()
	return nil
}

// logWriter is the state of the writer goroutine.
type logWriter struct {
	l       *queryLog
	f       *os.File
	bw      *bufio.Writer
	gz      *gzip.Writer
	line    []byte
	hour    time.Time // hour of l.cur
	retryAt time.Time // after a write error, when to open a file again
}

func (w *logWriter) run(quit, done chan struct{}) {
	defer close(done)
	w.startHour(time.Now().Truncate(time.Hour))
	w.l.cleanup(time.Now())
	flush := time.NewTicker(queryLogFlush)
	defer flush.Stop()
	save := time.NewTicker(queryLogSaveSum)
	defer save.Stop()
	for {
		select {
		case e := <-w.l.ch:
			w.record(e)
		case <-flush.C:
			w.flush()
		case <-save.C:
			if !w.rotate(time.Now()) {
				w.l.saveCur()
			}
		case done := <-w.l.clearCh:
			done <- w.clear()
		case <-quit:
			for n := len(w.l.ch); n > 0; n-- {
				w.record(<-w.l.ch)
			}
			w.closeSegment()
			w.l.saveCur()
			w.l.mu.Lock()
			w.l.cur = nil
			w.l.mu.Unlock()
			return
		}
	}
}

// clear deletes the history: the queued queries, the file being written,
// every other file and the counts of the current hour.
func (w *logWriter) clear() error {
	for n := len(w.l.ch); n > 0; n-- {
		<-w.l.ch
	}
	w.closeSegment()
	err := w.l.removeAll()
	w.l.mu.Lock()
	w.l.cur = newHourSum(w.hour)
	w.l.mu.Unlock()
	return err
}

// deleteHistory deletes every logged query and summary. While the writer
// runs, it does the deleting, so it does not go on writing to a deleted
// file. Logging goes on afterwards.
func (l *queryLog) deleteHistory() error {
	l.life.Lock() // the writer neither starts nor stops meanwhile
	defer l.life.Unlock()
	l.mu.Lock()
	running := l.quit != nil
	l.mu.Unlock()
	var err error
	if running {
		done := make(chan error)
		l.clearCh <- done
		err = <-done
	} else {
		err = l.removeAll()
		l.mu.Lock()
		if l.cur != nil {
			l.cur = newHourSum(l.cur.Hour)
		}
		l.mu.Unlock()
	}
	l.statsMu.Lock()
	clear(l.cache)
	l.statsGen++
	l.statsMu.Unlock()
	return err
}

// removeAll deletes the log files and the summaries.
func (l *queryLog) removeAll() error {
	var errs []error
	remove := func(path string) {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	segs, err := l.segments()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	for _, s := range segs {
		remove(filepath.Join(l.dir, s.name))
	}
	sums, err := os.ReadDir(filepath.Join(l.dir, "sum"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	for _, e := range sums {
		if isSumFile(e.Name()) {
			remove(filepath.Join(l.dir, "sum", e.Name()))
		}
	}
	return errors.Join(errs...)
}

// isSumFile reports whether name is an hour's summary, or the temporary
// file atomicfile.Write left behind if power was lost while saving one
// (".<summary name>-<random>"), which holds the same private counts.
func isSumFile(name string) bool {
	name = strings.TrimPrefix(name, ".")
	if len(name) < len(sumLayout) {
		return false
	}
	_, err := time.Parse(sumLayout, name[:len(sumLayout)])
	return err == nil && strings.HasPrefix(name[len(sumLayout):], ".json")
}

// startHour makes h the hour being counted, continuing its saved summary
// if CoreDNS restarted during it.
func (w *logWriter) startHour(h time.Time) {
	s, err := w.l.loadSum(h)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Warningf("Query log: %v", err)
		}
		s = newHourSum(h)
	}
	w.hour = h
	w.l.mu.Lock()
	w.l.cur = s
	w.l.mu.Unlock()
}

func (w *logWriter) rotate(t time.Time) bool {
	if h := t.Truncate(time.Hour); h.After(w.hour) {
		// An hour per file, so old ones can be deleted and searches can
		// skip the hours they do not need.
		w.closeSegment()
		w.l.saveCur()
		w.startHour(h)
		w.l.cleanup(t)
		return true
	}
	return false
}

func (w *logWriter) record(e queryEntry) {
	t := time.Unix(0, e.at)
	w.rotate(t)
	name := strings.ToLower(strings.TrimSuffix(e.name, "."))
	if name == "" {
		name = "."
	}
	client := ""
	if e.client.IsValid() {
		client = e.client.String()
	}
	w.l.mu.Lock()
	w.l.cur.count(t, name, client, e.result.blocked(), e.by, e.dur, e.qtype)
	w.l.mu.Unlock()

	if w.gz == nil && !w.open(t) {
		return
	}
	w.line = appendEntry(w.line[:0], t, name, client, e)
	if _, err := w.gz.Write(w.line); err != nil {
		w.fail(err)
	}
}

// open starts a new file for entries from t on.
func (w *logWriter) open(t time.Time) bool {
	if t.Before(w.retryAt) {
		return false
	}
	base := filepath.Join(w.l.dir, t.UTC().Format(segmentLayout))
	path := base + segmentExt
	var f *os.File
	var err error
	// Two files in the same second only happen around a Corefile reload.
	for i := 1; i <= 10; i++ {
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if !errors.Is(err, fs.ErrExist) {
			break
		}
		path = fmt.Sprintf("%s-%d%s", base, i, segmentExt)
	}
	if err != nil {
		w.fail(err)
		return false
	}
	w.f = f
	w.bw = bufio.NewWriterSize(f, 32<<10)
	w.gz, _ = gzip.NewWriterLevel(w.bw, gzip.BestSpeed)
	return true
}

// fail logs a write error, drops the file and waits a minute before
// opening another, so a full disk does not log an error per query.
func (w *logWriter) fail(err error) {
	log.Errorf("Query log: %v", err)
	if w.f != nil {
		w.f.Close()
	}
	w.f, w.bw, w.gz = nil, nil, nil
	w.retryAt = time.Now().Add(time.Minute)
}

func (w *logWriter) flush() {
	if w.gz == nil {
		return
	}
	if err := w.gz.Flush(); err != nil {
		w.fail(err)
		return
	}
	if err := w.bw.Flush(); err != nil {
		w.fail(err)
	}
}

func (w *logWriter) closeSegment() {
	if w.gz == nil {
		return
	}
	err := w.gz.Close()
	if err == nil {
		err = w.bw.Flush()
	}
	if cerr := w.f.Close(); err == nil {
		err = cerr
	}
	w.f, w.bw, w.gz = nil, nil, nil
	if err != nil {
		log.Errorf("Query log: %v", err)
	}
}

// appendEntry appends e as a JSON line.
func appendEntry(b []byte, t time.Time, name, client string, e queryEntry) []byte {
	b = append(b, `{"time":"`...)
	b = t.UTC().AppendFormat(b, "2006-01-02T15:04:05.000Z")
	b = append(b, `","client":`...)
	b = appendJSONString(b, client)
	b = append(b, `,"name":`...)
	b = appendJSONString(b, name)
	b = append(b, `,"type":`...)
	if s, ok := dns.TypeToString[e.qtype]; ok {
		b = appendJSONString(b, s)
	} else {
		b = appendJSONString(b, "TYPE"+strconv.Itoa(int(e.qtype)))
	}
	b = append(b, `,"rcode":`...)
	if s, ok := dns.RcodeToString[e.rcode]; ok {
		b = appendJSONString(b, s)
	} else {
		b = strconv.AppendInt(b, int64(e.rcode), 10)
	}
	b = append(b, `,"result":"`...)
	b = append(b, e.result.String()...)
	b = append(b, '"')
	if e.by != "" {
		b = append(b, `,"source":`...)
		b = appendJSONString(b, e.by)
	}
	if e.via != "" {
		b = append(b, `,"via":`...)
		b = appendJSONString(b, strings.ToLower(strings.TrimSuffix(e.via, ".")))
	}
	b = append(b, `,"ms":`...)
	b = strconv.AppendFloat(b, float64(e.dur.Microseconds())/1000, 'f', 1, 64)
	return append(b, "}\n"...)
}

// appendJSONString appends s as a JSON string. DNS names come escaped by
// the dns package, so this only needs the JSON escapes.
func appendJSONString(b []byte, s string) []byte {
	const hex = "0123456789abcdef"
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b = append(b, '\\', c)
		case c < 0x20 || c >= 0x7f:
			b = append(b, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		default:
			b = append(b, c)
		}
	}
	return append(b, '"')
}

// --- summaries ---

// hourSum counts the queries of one hour.
type hourSum struct {
	Hour    time.Time        `json:"hour"`
	Minutes [60][2]int64     `json:"minutes"` // queries and blocked queries, per minute
	Sources map[string]int64 `json:"sources"` // blocked queries per source
	Domains map[string]int64 `json:"domains"`
	Blocked map[string]int64 `json:"blocked"`
	Clients map[string]int64 `json:"clients"`
	// ClientsBlocked counts the blocked queries of the clients in Clients.
	ClientsBlocked map[string]int64 `json:"clients_blocked"`
	DurMsSum       float64          `json:"dur_ms_sum,omitzero"`
	DurCount       int64            `json:"dur_count,omitzero"`
	// DurHist counts the queries per response time range, as bounded by
	// durBounds, so the median and p95 can be found.
	DurHist [len(durBounds) + 1]int64 `json:"dur_hist"`
	Types   map[string]int64          `json:"types,omitempty"`
}

// durBounds are the upper bounds, in ms, of the response time ranges of
// hourSum.DurHist. The last range has no bound.
var durBounds = [...]float64{0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000}

// durQuantile returns the response time, in ms, below which fraction q of
// the queries counted in hist fall, interpolating within its range.
func durQuantile(hist *[len(durBounds) + 1]int64, q float64) float64 {
	var total int64
	for _, c := range hist {
		total += c
	}
	if total == 0 {
		return 0
	}
	rank := q * float64(total)
	var cum int64
	for i, c := range hist {
		if c == 0 || float64(cum+c) < rank {
			cum += c
			continue
		}
		lo := 0.0
		if i > 0 {
			lo = durBounds[i-1]
		}
		if i == len(durBounds) {
			return lo
		}
		return lo + (rank-float64(cum))/float64(c)*(durBounds[i]-lo)
	}
	return durBounds[len(durBounds)-1]
}

func newHourSum(h time.Time) *hourSum {
	s := &hourSum{Hour: h}
	s.init()
	return s
}

func (s *hourSum) init() {
	for _, m := range []*map[string]int64{&s.Sources, &s.Domains, &s.Blocked, &s.Clients, &s.ClientsBlocked, &s.Types} {
		if *m == nil {
			*m = map[string]int64{}
		}
	}
}

func (s *hourSum) count(t time.Time, name, client string, blocked bool, by string, dur time.Duration, qtype uint16) {
	m := min(max(int(t.Sub(s.Hour)/time.Minute), 0), 59)
	s.Minutes[m][0]++
	bump(s.Domains, name)
	if client != "" {
		bump(s.Clients, client)
	}
	if blocked {
		s.Minutes[m][1]++
		bump(s.Blocked, name)
		bump(s.Sources, by)
		if _, ok := s.Clients[client]; ok {
			s.ClientsBlocked[client]++
		}
	}
	if dur > 0 {
		ms := float64(dur.Nanoseconds()) / 1e6
		s.DurMsSum += ms
		s.DurCount++
		i := 0
		for i < len(durBounds) && ms > durBounds[i] {
			i++
		}
		s.DurHist[i]++
	}
	if qtype > 0 {
		tn := dns.TypeToString[qtype]
		if tn == "" {
			tn = fmt.Sprintf("TYPE%d", qtype)
		}
		bump(s.Types, tn)
	}
}

// bump counts k, unless m is full: a client asking for random names must
// not make the summary grow without bound.
func bump(m map[string]int64, k string) {
	if _, ok := m[k]; ok || len(m) < sumMaxKeys {
		m[k]++
	}
}

func (l *queryLog) sumPath(h time.Time) string {
	return filepath.Join(l.dir, "sum", h.UTC().Format(sumLayout)+".json")
}

func (l *queryLog) loadSum(h time.Time) (*hourSum, error) {
	data, err := os.ReadFile(l.sumPath(h))
	if err != nil {
		return nil, err
	}
	s := &hourSum{}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("%s: %w", l.sumPath(h), err)
	}
	s.Hour = h
	s.init()
	return s, nil
}

// saveCur saves the current hour's summary, keeping the top of each list.
func (l *queryLog) saveCur() {
	l.mu.Lock()
	if l.cur == nil {
		l.mu.Unlock()
		return
	}
	s := hourSum{
		Hour:    l.cur.Hour,
		Minutes: l.cur.Minutes,
		Sources: topMap(l.cur.Sources, sumKeepTop),
		Domains: topMap(l.cur.Domains, sumKeepTop),
		Blocked: topMap(l.cur.Blocked, sumKeepTop),
		Clients: topMap(l.cur.Clients, sumKeepTop),
		Types:   topMap(l.cur.Types, sumKeepTop),

		DurMsSum: l.cur.DurMsSum,
		DurCount: l.cur.DurCount,
		DurHist:  l.cur.DurHist,
	}
	s.ClientsBlocked = make(map[string]int64, len(s.Clients))
	for c := range s.Clients {
		if n := l.cur.ClientsBlocked[c]; n > 0 {
			s.ClientsBlocked[c] = n
		}
	}
	l.mu.Unlock()
	data, err := json.Marshal(&s)
	if err == nil {
		err = atomicfile.Write(l.sumPath(s.Hour), bytes.NewReader(data), 0o640)
	}
	if err != nil {
		log.Errorf("Query log: saving summary: %v", err)
	}
}

func topMap(m map[string]int64, n int) map[string]int64 {
	if len(m) <= n {
		return maps.Clone(m)
	}
	out := make(map[string]int64, n)
	for _, e := range top(m, n) {
		out[e.Name] = e.Count
	}
	return out
}

type countEntry struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
	Alias string `json:"alias,omitempty"` // friendly name configured in client aliases
	Note  string `json:"note,omitempty"`  // a client's note from the client scopes
	// Blocked is how many of a client's queries were blocked.
	Blocked int64 `json:"blocked,omitzero"`
}

// top returns the n largest counts, largest first, ties by name.
func top(m map[string]int64, n int) []countEntry {
	out := make([]countEntry, 0, len(m))
	for k, v := range m {
		out = append(out, countEntry{Name: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// cleanup deletes files older than keep. A file holds up to an hour from
// the time in its name.
func (l *queryLog) cleanup(now time.Time) {
	cutoff := now.Add(-time.Duration(l.keep.Load()) - time.Hour)
	remove := func(dir, layout string) {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			name := strings.TrimPrefix(e.Name(), ".") // a summary's leftover temporary file
			if len(name) < len(layout) {
				continue
			}
			t, err := time.Parse(layout, name[:len(layout)])
			if err != nil || !t.Before(cutoff) {
				continue
			}
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				log.Warningf("Query log: %v", err)
			}
		}
	}
	remove(l.dir, segmentLayout)
	remove(filepath.Join(l.dir, "sum"), sumLayout)
}

// --- stats ---

type statsRange struct {
	name            string
	span, step, ttl time.Duration
}

// statsRangeInfo describes one stats range offered to the UI.
type statsRangeInfo struct {
	Name    string `json:"name"`
	Span    int64  `json:"span"`    // seconds
	Refresh int64  `json:"refresh"` // cache time in seconds
}

var baseStatsRanges = []statsRange{
	{name: "1h", span: time.Hour, step: time.Minute, ttl: 10 * time.Second},
	{name: "24h", span: 24 * time.Hour, step: 15 * time.Minute, ttl: 30 * time.Second},
	// Rebuilding the long ranges reads up to 720 summaries (about a second
	// and 20 MB of garbage on a small board), and their bars are hours
	// wide, so they are kept longer.
	{name: "7d", span: 7 * 24 * time.Hour, step: 2 * time.Hour, ttl: 5 * time.Minute},
	{name: "30d", span: 30 * 24 * time.Hour, step: 12 * time.Hour, ttl: 15 * time.Minute},
}

var statsSteps = []time.Duration{
	time.Minute,
	2 * time.Minute,
	5 * time.Minute,
	10 * time.Minute,
	15 * time.Minute,
	30 * time.Minute,
	time.Hour,
	2 * time.Hour,
	3 * time.Hour,
	4 * time.Hour,
	6 * time.Hour,
	8 * time.Hour,
	12 * time.Hour,
}

const maxStatsBars = 100

// statsRangesFor returns the ranges available for keep, always starting with
// 1h and capped at 30d. When keep is below 30d and does not match the last
// standard stop, keep truncated to whole hours is added as the final range.
func statsRangesFor(keep time.Duration) []statsRange {
	capSpan := keep.Truncate(time.Hour)
	out := make([]statsRange, 0, len(baseStatsRanges))
	out = append(out, baseStatsRanges[0])
	for _, r := range baseStatsRanges[1:] {
		if r.span <= capSpan {
			out = append(out, r)
		}
	}
	maxSpan := baseStatsRanges[len(baseStatsRanges)-1].span
	if last := out[len(out)-1]; capSpan > last.span && capSpan < maxSpan {
		out = append(out, customStatsRange(capSpan))
	}
	return out
}

func customStatsRange(span time.Duration) statsRange {
	name := fmt.Sprintf("%dh", span/time.Hour)
	if span >= 48*time.Hour && span%(24*time.Hour) == 0 {
		name = fmt.Sprintf("%dd", span/(24*time.Hour))
	}
	step := time.Hour
	for _, s := range statsSteps {
		if span%s == 0 {
			step = s
			if span/s <= maxStatsBars {
				break
			}
		}
	}
	var ttl time.Duration
	switch {
	case span <= 24*time.Hour:
		ttl = 30 * time.Second
	case span <= 7*24*time.Hour:
		ttl = 5 * time.Minute
	case span <= 14*24*time.Hour:
		ttl = 10 * time.Minute
	default:
		ttl = 15 * time.Minute
	}
	return statsRange{name: name, span: span, step: step, ttl: ttl}
}

func resolveStatsRange(rng string, keep time.Duration) (statsRange, []statsRange, bool) {
	ranges := statsRangesFor(keep)
	if rng == "" {
		for _, r := range ranges {
			if r.name == "24h" {
				return r, ranges, true
			}
		}
		return ranges[len(ranges)-1], ranges, true
	}
	for _, r := range ranges {
		if r.name == rng {
			return r, ranges, true
		}
	}
	// A standard range longer than keep clamps to the largest available range.
	for _, r := range baseStatsRanges {
		if r.name == rng {
			return ranges[len(ranges)-1], ranges, true
		}
	}
	return statsRange{}, ranges, false
}

func statsRangeInfos(ranges []statsRange) []statsRangeInfo {
	out := make([]statsRangeInfo, len(ranges))
	for i, r := range ranges {
		out[i] = statsRangeInfo{
			Name:    r.name,
			Span:    int64(r.span / time.Second),
			Refresh: int64(r.ttl / time.Second),
		}
	}
	return out
}

type statsResponse struct {
	Enabled bool      `json:"enabled"`
	Start   time.Time `json:"start"`
	Step    int64     `json:"step"` // seconds per bucket
	Queries []int64   `json:"queries"`
	Blocked []int64   `json:"blocked"`
	Total   int64     `json:"total"`
	// TotalBlocked counts the blocked queries.
	TotalBlocked int64 `json:"total_blocked"`
	// MedianMs and P95Ms are response times in ms. Hours saved before
	// response times were counted per range only give an average, shown
	// as the median.
	MedianMs   float64      `json:"median_ms"`
	P95Ms      float64      `json:"p95_ms"`
	TopDomains []countEntry `json:"top_domains"`
	TopBlocked []countEntry `json:"top_blocked"`
	TopClients []countEntry `json:"top_clients"`
	Types      []countEntry `json:"types,omitempty"`
	Sources    []countEntry `json:"sources"` // blocked queries per source
	Dropped    int64        `json:"dropped"` // entries dropped since CoreDNS started
	Keep       int64        `json:"keep"`    // seconds of history kept
	// Off and PausedUntil say whether logging was stopped from the UI.
	Off         bool       `json:"off"`
	PausedUntil *time.Time `json:"paused_until,omitempty"`
	// Exclude are the clients not logged, as client lines.
	Exclude []string `json:"exclude"`
	// Aliases are the client aliases, as lines of IP and alias name.
	Aliases []string `json:"aliases,omitempty"`
	// Range is the range served (may differ from the requested one when a
	// longer standard range is clamped to keep).
	Range string `json:"range,omitempty"`
	// Ranges lists the available ranges for keep, in ascending order.
	Ranges []statsRangeInfo `json:"ranges,omitempty"`
}

func (r statsResponse) clone() statsResponse {
	r.Queries = slices.Clone(r.Queries)
	r.Blocked = slices.Clone(r.Blocked)
	r.TopDomains = slices.Clone(r.TopDomains)
	r.TopBlocked = slices.Clone(r.TopBlocked)
	r.TopClients = slices.Clone(r.TopClients)
	r.Types = slices.Clone(r.Types)
	r.Sources = slices.Clone(r.Sources)
	r.Exclude = slices.Clone(r.Exclude)
	r.Aliases = slices.Clone(r.Aliases)
	r.Ranges = slices.Clone(r.Ranges)
	return r
}

// stats sums the hours of range rng up to now. Standard ranges longer than
// keep clamp to the largest available range; an empty rng picks 24h or the
// largest available range. Buckets are aligned to the local clock. The top
// lists count whole hours, so the first one in the range may add some queries
// from before it.
func (l *queryLog) stats(rng string, now time.Time) (statsResponse, bool) {
	keep := time.Duration(l.keep.Load())
	r, ranges, ok := resolveStatsRange(rng, keep)
	if !ok {
		return statsResponse{}, false
	}
	keepSec := int64(keep / time.Second)
	cached := func() (statsResponse, int, bool) {
		l.statsMu.Lock()
		defer l.statsMu.Unlock()
		if c, ok := l.cache[r.name]; ok && c.resp.Keep == keepSec && now.Sub(c.at) < r.ttl && !now.Before(c.at) {
			out := c.resp.clone()
			out.Dropped = l.dropped.Load()
			return out, l.statsGen, true
		}
		return statsResponse{}, l.statsGen, false
	}
	// A fresh range is served while another one is being computed.
	if out, _, ok := cached(); ok {
		return out, true
	}
	l.buildMu.Lock()
	defer l.buildMu.Unlock()
	out, gen, ok := cached() // computed while we waited?
	if ok {
		return out, true
	}

	_, off := now.Zone()
	offset := time.Duration(off) * time.Second
	end := now.Add(offset).Truncate(r.step).Add(r.step).Add(-offset)
	start := end.Add(-r.span)
	n := int(r.span / r.step)
	resp := statsResponse{
		Enabled: true,
		Start:   start,
		Step:    int64(r.step / time.Second),
		Queries: make([]int64, n),
		Blocked: make([]int64, n),
		Keep:    keepSec,
		Range:   r.name,
		Ranges:  statsRangeInfos(ranges),
	}
	acc := newHourSum(time.Time{})
	var totalDurMs float64
	var totalDurCount int64
	var hist [len(durBounds) + 1]int64
	add := func(s *hourSum) {
		totalDurMs += s.DurMsSum
		totalDurCount += s.DurCount
		for i, c := range s.DurHist {
			hist[i] += c
		}
		for m, c := range s.Minutes {
			t := s.Hour.Add(time.Duration(m) * time.Minute)
			if t.Before(start) || !t.Before(end) {
				continue
			}
			i := int(t.Sub(start) / r.step)
			resp.Queries[i] += c[0]
			resp.Blocked[i] += c[1]
		}
		for _, p := range [][2]map[string]int64{{acc.Domains, s.Domains}, {acc.Blocked, s.Blocked}, {acc.Clients, s.Clients}, {acc.ClientsBlocked, s.ClientsBlocked}, {acc.Sources, s.Sources}, {acc.Types, s.Types}} {
			for k, v := range p[1] {
				p[0][k] += v
			}
		}
	}
	for h := start.Truncate(time.Hour); h.Before(end) && !h.After(now); h = h.Add(time.Hour) {
		l.mu.Lock()
		if l.cur != nil && l.cur.Hour.Equal(h) {
			add(l.cur)
			l.mu.Unlock()
			continue
		}
		l.mu.Unlock()
		if s, err := l.loadSum(h); err == nil {
			add(s)
		} else if !errors.Is(err, fs.ErrNotExist) {
			log.Warningf("Query log: %v", err)
		}
	}
	for i := range resp.Queries {
		resp.Total += resp.Queries[i]
		resp.TotalBlocked += resp.Blocked[i]
	}
	resp.TopDomains = top(acc.Domains, statsTop)
	resp.TopBlocked = top(acc.Blocked, statsTop)
	resp.TopClients = top(acc.Clients, statsTop)
	for i := range resp.TopClients {
		resp.TopClients[i].Blocked = acc.ClientsBlocked[resp.TopClients[i].Name]
	}
	resp.Types = top(acc.Types, statsTop)
	resp.Sources = top(acc.Sources, statsTop)
	resp.MedianMs = durQuantile(&hist, 0.5)
	resp.P95Ms = durQuantile(&hist, 0.95)
	if resp.MedianMs == 0 && totalDurCount > 0 {
		resp.MedianMs = totalDurMs / float64(totalDurCount)
	}
	resp.Dropped = l.dropped.Load()
	l.statsMu.Lock()
	if l.statsGen == gen && time.Duration(l.keep.Load()) == keep {
		l.cache[r.name] = cachedStats{at: now, resp: resp}
	}
	l.statsMu.Unlock()
	return resp.clone(), true
}

// parseKeep reads how long to keep the query log: a Go duration or a
// number of days ("14d"), at least an hour.
func parseKeep(s string) (time.Duration, error) {
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 || n > 3650 {
			return 0, fmt.Errorf("invalid querylog keep %q", s)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("invalid querylog keep %q: must be a duration or a number of days, such as 14d", s)
		}
	}
	if d < time.Hour {
		return 0, fmt.Errorf("invalid querylog keep %q: must be at least 1h", s)
	}
	return d, nil
}
