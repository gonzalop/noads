package noads

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/coredns/coredns/plugin/pkg/reuseport"
	"github.com/gonzalop/noads/internal/atomicfile"
)

//go:embed ui
var uiFiles embed.FS

const (
	recentSize = 200
	maxPause   = 24 * time.Hour

	// Files shared with the builder and noads-builder.path.
	statusFile  = "last-build.json"
	rebuildFile = "rebuild.request"
)

// webUI serves the admin page and its JSON API.
type webUI struct {
	na        *NoAds
	dir       string
	startedAt time.Time
	hosts     map[string]bool // host names accepted besides IPs and localhost
	hostname  string

	password string // if non-empty, requires authentication
	// passwordErr is set when the password could not be loaded; the UI
	// then does not start rather than run without it.
	passwordErr error
	authKey     []byte // secret key for signing session tokens
	logins      loginLimiter
	now         func() time.Time // the clock logins are limited by; fixed in tests

	checking chan struct{} // holds a token while a blocklist is checked
	srv      *http.Server
}

func newWebUI(na *NoAds, dir string) *webUI {
	u := &webUI{
		na:        na,
		dir:       dir,
		startedAt: time.Now().Round(0),
		hosts:     map[string]bool{"localhost": true},
		checking:  make(chan struct{}, 1),
		authKey:   getProcessAuthKey(),
		now:       time.Now,
	}
	u.password, u.passwordErr = loadPassword(dir)
	if hn, err := os.Hostname(); err == nil {
		hn = strings.ToLower(hn)
		u.hostname = hn
		u.hosts[hn] = true
		u.hosts[strings.SplitN(hn, ".", 2)[0]] = true
	}
	return u
}

func parseUIAddr(addr string) (network, target string, err error) {
	if path, ok := strings.CutPrefix(addr, "unix:"); ok {
		path = strings.TrimPrefix(path, "//")
		if path == "" {
			return "", "", errors.New("empty unix socket path")
		}
		return "unix", path, nil
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return "", "", err
	}
	return "tcp", addr, nil
}

func listenUnix(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		conn, err := net.DialTimeout("unix", path, 500*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil, fmt.Errorf("%s is already in use", path)
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func (u *webUI) start() error {
	if u.passwordErr != nil {
		log.Errorf("Web UI not started: cannot load its password: %v", u.passwordErr)
		return nil
	}
	network, target, err := parseUIAddr(u.na.uiAddr)
	if err != nil {
		return fmt.Errorf("noads ui: %w", err)
	}
	var ln net.Listener
	if network == "unix" {
		ln, err = listenUnix(target)
	} else {
		ln, err = reuseport.Listen("tcp", target)
	}
	if err != nil {
		return fmt.Errorf("noads ui: %w", err)
	}
	srv := &http.Server{
		Handler:           u.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	u.srv = srv
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("Web UI server stopped: %v", err)
		}
	}()
	if network == "unix" {
		log.Infof("Web UI listening on unix:%s", ln.Addr())
	} else {
		log.Infof("Web UI listening on http://%s/", ln.Addr())
		if host, _, _ := net.SplitHostPort(target); !isLoopback(host) && u.password == "" {
			log.Warningf("Web UI on %s is reachable from other machines and has no authentication", target)
		}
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
	mux.HandleFunc("GET /api/auth", u.handleAuth)
	mux.HandleFunc("POST /api/login", u.handleLogin)
	mux.HandleFunc("POST /api/logout", u.handleLogout)
	mux.HandleFunc("GET /api/status", u.requireAuth(u.handleStatus))
	mux.HandleFunc("GET /api/backup", u.requireAuth(u.handleGetBackup))
	mux.HandleFunc("POST /api/backup", u.requireAuth(u.handlePostBackup))
	mux.HandleFunc("GET /api/lists/{list}", u.requireAuth(u.handleGetList))
	mux.HandleFunc("PUT /api/lists/{list}", u.requireAuth(u.handlePutList))
	mux.HandleFunc("POST /api/lists/{list}/append", u.requireAuth(u.handleAppendList))
	mux.HandleFunc("POST /api/rebuild", u.requireAuth(u.handleRebuild))
	mux.HandleFunc("GET /api/blocklists", u.requireAuth(u.handleGetBlocklists))
	mux.HandleFunc("GET /api/blocklists/suggested", u.requireAuth(u.handleSuggestedBlocklists))
	mux.HandleFunc("PUT /api/blocklists", u.requireAuth(u.handlePutBlocklists))
	mux.HandleFunc("POST /api/blocklists/check", u.requireAuth(u.handleCheckBlocklist))
	mux.HandleFunc("POST /api/pause", u.requireAuth(u.handlePause))
	mux.HandleFunc("POST /api/sources", u.requireAuth(u.handleCreateSource))
	mux.HandleFunc("POST /api/sources/{source}", u.requireAuth(u.handleSource))
	mux.HandleFunc("DELETE /api/sources/{source}", u.requireAuth(u.handleDeleteSource))
	mux.HandleFunc("PUT /api/sources/{source}/schedule", u.requireAuth(u.handleSchedule))
	mux.HandleFunc("PUT /api/sources/{source}/clients", u.requireAuth(u.handleClients))
	mux.HandleFunc("GET /api/check", u.requireAuth(u.handleCheck))
	mux.HandleFunc("POST /api/tempallow", u.requireAuth(u.handleTempAllow))
	mux.HandleFunc("GET /api/recent", u.requireAuth(u.handleRecent))
	mux.HandleFunc("POST /api/recent/clear", u.requireAuth(u.handleClearRecent))
	mux.HandleFunc("GET /api/stats", u.requireAuth(u.handleStats))
	mux.HandleFunc("GET /api/queries", u.requireAuth(u.handleQueries))
	mux.HandleFunc("POST /api/querylog", u.requireAuth(u.handleQueryLog))
	mux.HandleFunc("PUT /api/querylog/exclude", u.requireAuth(u.handleQueryLogExclude))
	mux.HandleFunc("PUT /api/querylog/aliases", u.requireAuth(u.handleQueryLogAliases))
	mux.HandleFunc("POST /api/querylog/delete", u.requireAuth(u.handleQueryLogDelete))
	mux.HandleFunc("POST /api/safesearch", u.requireAuth(u.handleSafeSearch))
	mux.HandleFunc("POST /api/rebind", u.requireAuth(u.handleRebind))
	mux.HandleFunc("POST /api/blockmode", u.requireAuth(u.handleBlockMode))
	// Rejects writes sent by browsers from other sites (CSRF).
	return u.guard(http.NewCrossOriginProtection().Handler(mux))
}

// guard rejects requests for unexpected host names, which stops DNS
// rebinding: a hostile page whose name resolves to this machine would
// otherwise count as same-origin. Unix domain sockets ("@") are exempt:
// browsers cannot connect to them directly, and a local reverse proxy either
// routes by its own virtual host or sends a custom Host header.
func (u *webUI) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RemoteAddr != "@" && !u.allowedHost(r.Host) {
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

type sourceInfo struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"` // "downloaded", "list" or "allow"
	Enabled     bool       `json:"enabled"`
	PausedUntil *time.Time `json:"paused_until,omitempty"`
	// Entries is the number of distinct entries CoreDNS has loaded.
	Entries int64 `json:"entries"`
	// Blocked is the number of requests blocked by this source since startup.
	Blocked int64 `json:"blocked"`
	// Schedule lists the windows when the source is active; empty means
	// always. ScheduledOff is true outside them, and NextChange is when
	// that flips.
	Schedule     []window   `json:"schedule"`
	ScheduledOff bool       `json:"scheduled_off"`
	NextChange   *time.Time `json:"next_change,omitempty"`
	// NextChangeClock is NextChange on the server's clock, as schedules
	// are: "21:00", or "Fri 21:00" when it is not today.
	NextChangeClock string `json:"next_change_clock,omitempty"`
	// Clients is the client scope, missing when the source applies to
	// every client.
	Clients *clientScope `json:"clients,omitempty"`
}

type statusResponse struct {
	Now time.Time `json:"now"`
	// Clock and Zone are the server's local time and zone, which
	// schedules use.
	Clock    string `json:"clock"`
	Zone     string `json:"zone"`
	Hostname string `json:"hostname,omitempty"`
	// Sources lists the downloaded lists, the named lists and the
	// allowlist, in that order.
	Sources            []sourceInfo         `json:"sources"`
	Blocklist          blocklistInfo        `json:"blocklist"`
	Reload             *reloadInfo          `json:"reload,omitempty"`
	LastBuild          jsontext.Value       `json:"last_build,omitempty"`
	RebuildRequestedAt *time.Time           `json:"rebuild_requested_at,omitempty"`
	TotalBlocked       int64                `json:"total_blocked"`
	TempAllow          map[string]time.Time `json:"temp_allow,omitempty"`
	SafeSearch         bool                 `json:"safesearch"`
	RebindProtect      bool                 `json:"rebind_protect"`
	BlockMode          string               `json:"block_mode"`
	// QueryLog is whether queries are being logged now. The page shows
	// Recently blocked only when they are not.
	QueryLog bool `json:"query_log"`
}

func (u *webUI) handleStatus(w http.ResponseWriter, _ *http.Request) {
	now := time.Now()
	zone, _ := now.Zone()
	resp := statusResponse{Now: now.UTC(), Clock: now.Format("Mon 15:04"), Zone: zone, Hostname: u.hostname}
	u.na.fillStatus(&resp, now)
	if data, err := os.ReadFile(filepath.Join(u.dir, statusFile)); err == nil && jsontext.Value(data).IsValid() {
		resp.LastBuild = data
	}
	// install.sh creates an empty rebuild.request; real requests are not
	// empty. Requests older than this instance's startup are ignored.
	if fi, err := os.Stat(filepath.Join(u.dir, rebuildFile)); err == nil && fi.Size() > 0 {
		t := fi.ModTime().UTC()
		if !t.Before(u.startedAt.Add(-time.Second)) {
			resp.RebuildRequestedAt = &t
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- rebuild ---

// requestRebuild writes rebuild.request, which noads-builder.path watches.
// It is written in place (not renamed) because PathModified= fires when a
// file opened for writing is closed.
func (u *webUI) requestRebuild() error {
	stamp := time.Now().UTC().Format(time.RFC3339) + "\n"
	return os.WriteFile(filepath.Join(u.dir, rebuildFile), []byte(stamp), 0644)
}

func (u *webUI) handleRebuild(w http.ResponseWriter, _ *http.Request) {
	if err := u.requestRebuild(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"requested_at": time.Now().UTC()})
}

// --- helpers ---

func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := json.UnmarshalRead(r.Body, dst); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		log.Errorf("Encoding JSON response: %v", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// writeFileAtomic replaces path with data, readable by all, so no reader
// sees a half-written file, even after a crash.
func writeFileAtomic(path string, data []byte) error {
	return atomicfile.Write(path, bytes.NewReader(data), 0o644)
}

func version(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:16])
}

func isSafeListID(id string) bool {
	if len(id) == 0 || len(id) > 60 || isReservedListID(id) {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}
