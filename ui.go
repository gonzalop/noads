package noads

import (
	"bufio"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coredns/coredns/plugin/pkg/reuseport"
	"github.com/gonzalop/noads/trie"
	"github.com/miekg/dns"
)

//go:embed ui
var uiFiles embed.FS

const (
	recentSize  = 200
	maxListSize = 1 << 20 // largest list file the UI accepts
	maxPause    = 24 * time.Hour

	// Files shared with the builder and noads-builder.path.
	extraFile   = "extra.domains"
	allowFile   = "allow.domains"
	statusFile  = "last-build.json"
	rebuildFile = "rebuild.request"
)

// webUI serves the admin page and its JSON API.
type webUI struct {
	na    *NoAds
	dir   string
	hosts map[string]bool // host names accepted besides IPs and localhost

	mu  sync.Mutex // serializes changes to extra.domains
	srv *http.Server
}

func newWebUI(na *NoAds, dir string) *webUI {
	u := &webUI{na: na, dir: dir, hosts: map[string]bool{"localhost": true}}
	if hn, err := os.Hostname(); err == nil {
		hn = strings.ToLower(hn)
		u.hosts[hn] = true
		u.hosts[strings.SplitN(hn, ".", 2)[0]] = true
	}
	return u
}

func (u *webUI) start() error {
	ln, err := reuseport.Listen("tcp", u.na.uiAddr)
	if err != nil {
		return fmt.Errorf("noads ui: %w", err)
	}
	u.srv = &http.Server{
		Handler:           u.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go u.srv.Serve(ln)
	log.Infof("Web UI listening on http://%s/", ln.Addr())
	if host, _, _ := net.SplitHostPort(u.na.uiAddr); !isLoopback(host) {
		log.Warningf("Web UI on %s is reachable from other machines and has no authentication", u.na.uiAddr)
	}
	return nil
}

func (u *webUI) stop() error {
	if u.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := u.srv.Shutdown(ctx); err != nil {
		log.Infof("Failed to stop web UI: %v", err)
	}
	u.srv = nil
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (u *webUI) handler() http.Handler {
	static, _ := fs.Sub(uiFiles, "ui")
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /api/status", u.handleStatus)
	mux.HandleFunc("GET /api/lists/{list}", u.handleGetList)
	mux.HandleFunc("PUT /api/lists/{list}", u.handlePutList)
	mux.HandleFunc("POST /api/rebuild", u.handleRebuild)
	mux.HandleFunc("POST /api/pause", u.handlePause)
	mux.HandleFunc("GET /api/check", u.handleCheck)
	mux.HandleFunc("GET /api/recent", u.handleRecent)
	// Rejects writes sent by browsers from other sites (CSRF).
	return u.guard(http.NewCrossOriginProtection().Handler(mux))
}

// guard rejects requests for unexpected host names, which stops DNS
// rebinding: a hostile page whose name resolves to this machine would
// otherwise count as same-origin.
func (u *webUI) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !u.allowedHost(r.Host) {
			http.Error(w, "unexpected Host header", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (u *webUI) allowedHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return net.ParseIP(host) != nil || u.hosts[host]
}

// --- status ---

type blocklistInfo struct {
	LoadedAt *time.Time `json:"loaded_at,omitempty"`
	BuiltAt  *time.Time `json:"built_at,omitempty"`
	Nodes    int        `json:"nodes"`
}

// reloadInfo describes how CoreDNS picks up a new blocklist. It is absent
// when the Corefile has no reload, so the list is only loaded at startup.
type reloadInfo struct {
	EverySeconds float64   `json:"every_seconds"`
	NextCheck    time.Time `json:"next_check"`
}

type statusResponse struct {
	Now                time.Time       `json:"now"`
	PausedUntil        *time.Time      `json:"paused_until,omitempty"`
	Blocklist          blocklistInfo   `json:"blocklist"`
	Reload             *reloadInfo     `json:"reload,omitempty"`
	LastBuild          json.RawMessage `json:"last_build,omitempty"`
	RebuildRequestedAt *time.Time      `json:"rebuild_requested_at,omitempty"`
	// ListsModified holds when each list file was last saved, by list name.
	ListsModified map[string]time.Time `json:"lists_modified"`
}

func (u *webUI) handleStatus(w http.ResponseWriter, r *http.Request) {
	resp := statusResponse{Now: time.Now().UTC()}
	if u.na.paused() {
		t := time.Unix(0, u.na.pausedUntil.Load()).UTC()
		resp.PausedUntil = &t
	}
	if ts := u.na.loadedAt.Load(); ts != 0 {
		t := time.Unix(ts, 0).UTC()
		resp.Blocklist.LoadedAt = &t
	}
	if tr, ok := u.na.blocked.Load().(*trie.Trie); ok && tr != nil {
		resp.Blocklist.Nodes = len(tr.Nodes)
		if tr.BuildTime != 0 {
			t := time.Unix(tr.BuildTime, 0).UTC()
			resp.Blocklist.BuiltAt = &t
		}
	}
	if every := u.na.reloadEvery; every > 0 {
		next := time.Unix(0, u.na.lastCheck.Load()).Add(every)
		if now := time.Now(); next.Before(now) {
			next = now // a check is due now
		}
		resp.Reload = &reloadInfo{EverySeconds: every.Seconds(), NextCheck: next.UTC()}
	}
	resp.ListsModified = map[string]time.Time{}
	for name, file := range lists {
		if fi, err := os.Stat(filepath.Join(u.dir, file)); err == nil {
			resp.ListsModified[name] = fi.ModTime().UTC()
		}
	}
	if data, err := os.ReadFile(filepath.Join(u.dir, statusFile)); err == nil && json.Valid(data) {
		resp.LastBuild = data
	}
	if fi, err := os.Stat(filepath.Join(u.dir, rebuildFile)); err == nil {
		t := fi.ModTime().UTC()
		resp.RebuildRequestedAt = &t
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- extra.domains and allow.domains ---

// lists maps the API name of each editable list to its file.
var lists = map[string]string{"block": extraFile, "allow": allowFile}

type listResponse struct {
	Content string `json:"content"`
	Version string `json:"version"`
}

type listRequest struct {
	Content string `json:"content"`
	// Version is the one returned by the last GET. A save is rejected if
	// the file changed since, so concurrent edits are not lost.
	Version string `json:"version"`
	Rebuild bool   `json:"rebuild"`
}

type lineError struct {
	Line  int    `json:"line"`
	Text  string `json:"text"`
	Error string `json:"error"`
}

func (u *webUI) readList(file string) (string, error) {
	data, err := os.ReadFile(filepath.Join(u.dir, file))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(data), err
}

// listTrie builds a trie from one list, to answer whether it covers a name.
// Builder.Add gives exact and "*." entries the same meaning in both lists.
func (u *webUI) listTrie(file string) (*trie.Trie, error) {
	content, err := u.readList(file)
	if err != nil {
		return nil, err
	}
	b := trie.NewBuilder()
	for line := range strings.Lines(content) {
		for _, d := range trie.HostsLineDomains(line) {
			b.Add(d)
		}
	}
	return b.Build(), nil
}

func version(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:16])
}

func listFile(w http.ResponseWriter, r *http.Request) (string, bool) {
	file, ok := lists[r.PathValue("list")]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown list")
	}
	return file, ok
}

func (u *webUI) handleGetList(w http.ResponseWriter, r *http.Request) {
	file, ok := listFile(w, r)
	if !ok {
		return
	}
	content, err := u.readList(file)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Content: content, Version: version(content)})
}

func (u *webUI) handlePutList(w http.ResponseWriter, r *http.Request) {
	file, ok := listFile(w, r)
	if !ok {
		return
	}
	var req listRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxListSize+4096)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	content := strings.ReplaceAll(req.Content, "\r\n", "\n")
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if len(content) > maxListSize {
		writeError(w, http.StatusRequestEntityTooLarge, "file too large")
		return
	}
	if errs := validateList(content); len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "some lines are not valid", "lines": errs})
		return
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	current, err := u.readList(file)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Version != version(current) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "the file was changed by someone else; reload it and apply your edits again",
			"version": version(current),
		})
		return
	}
	if err := writeFileAtomic(filepath.Join(u.dir, file), []byte(content)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Rebuild {
		if err := u.requestRebuild(); err != nil {
			writeError(w, http.StatusInternalServerError, "saved, but requesting a rebuild failed: "+err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, listResponse{Content: content, Version: version(content)})
}

// validateList checks a list with the rules the builder uses, and also
// flags lines the builder would silently skip.
func validateList(content string) []lineError {
	var errs []lineError
	b := trie.NewBuilder()
	sc := bufio.NewScanner(strings.NewReader(content))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		t := strings.TrimSpace(line)
		domains := trie.HostsLineDomains(t)
		if len(domains) == 0 && t != "" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, "!") {
			errs = append(errs, lineError{n, line, "not a domain or hosts-file line"})
		}
		for _, d := range domains {
			if err := b.Add(d); err != nil {
				errs = append(errs, lineError{n, line, err.Error()})
			}
		}
		if len(errs) >= 50 {
			break
		}
	}
	if err := sc.Err(); err != nil {
		errs = append(errs, lineError{0, "", err.Error()})
	}
	return errs
}

// writeFileAtomic replaces path with data via a temp file and rename, so the
// builder never reads a half-written file.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// --- rebuild ---

// requestRebuild writes rebuild.request, which noads-builder.path watches.
// It is written in place (not renamed) because PathModified= fires when a
// file opened for writing is closed.
func (u *webUI) requestRebuild() error {
	stamp := time.Now().UTC().Format(time.RFC3339) + "\n"
	return os.WriteFile(filepath.Join(u.dir, rebuildFile), []byte(stamp), 0644)
}

func (u *webUI) handleRebuild(w http.ResponseWriter, r *http.Request) {
	if err := u.requestRebuild(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"requested_at": time.Now().UTC()})
}

// --- pause ---

func (u *webUI) handlePause(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int `json:"minutes"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	d := time.Duration(req.Minutes) * time.Minute
	if d < 0 || d > maxPause {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("minutes must be between 0 and %d", int(maxPause.Minutes())))
		return
	}
	if d == 0 {
		u.na.pausedUntil.Store(0)
		log.Infof("Blocking resumed from the web UI")
		writeJSON(w, http.StatusOK, map[string]any{"paused_until": nil})
		return
	}
	until := time.Now().Add(d)
	u.na.pausedUntil.Store(until.UnixNano())
	log.Infof("Blocking paused from the web UI until %s", until.Format(time.RFC3339))
	writeJSON(w, http.StatusOK, map[string]any{"paused_until": until.UTC()})
}

// --- check ---

func (u *webUI) handleCheck(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	name = strings.TrimSuffix(name, ".")
	if _, ok := dns.IsDomainName(name); !ok || name == "" {
		writeError(w, http.StatusBadRequest, "not a valid domain name")
		return
	}
	resp := map[string]any{
		"domain":  name,
		"blocked": u.na.isBlocked(dns.Fqdn(name)),
	}
	// Whether the user's lists cover it, i.e. whether editing them can
	// change the answer. They may not be built into the blocklist yet.
	if tr, err := u.listTrie(extraFile); err == nil {
		resp["in_block"] = tr.Search(name)
	}
	if tr, err := u.listTrie(allowFile); err == nil {
		resp["in_allow"] = tr.Search(name)
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- recently blocked ---

func (u *webUI) handleRecent(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, u.na.recent.entries())
}

type recentEntry struct {
	Time   time.Time `json:"time"`
	Name   string    `json:"name"`
	Type   string    `json:"type"`
	Client string    `json:"client"`
}

// recentLog keeps the last few blocked queries in a ring buffer.
type recentLog struct {
	mu   sync.Mutex
	buf  []recentEntry
	next int
	full bool
}

func newRecentLog(n int) *recentLog { return &recentLog{buf: make([]recentEntry, n)} }

func (l *recentLog) add(name string, qtype uint16, client net.Addr) {
	e := recentEntry{Time: time.Now().UTC(), Name: name, Type: dns.TypeToString[qtype]}
	if client != nil {
		e.Client = client.String()
		if host, _, err := net.SplitHostPort(e.Client); err == nil {
			e.Client = host
		}
	}
	l.mu.Lock()
	l.buf[l.next] = e
	l.next = (l.next + 1) % len(l.buf)
	if l.next == 0 {
		l.full = true
	}
	l.mu.Unlock()
}

// entries returns the logged queries, newest first.
func (l *recentLog) entries() []recentEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.next
	if l.full {
		n = len(l.buf)
	}
	out := make([]recentEntry, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, l.buf[(l.next-i+len(l.buf))%len(l.buf)])
	}
	return out
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
