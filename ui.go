package noads

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coredns/coredns/plugin/pkg/reuseport"
	"github.com/gonzalop/noads/internal/atomicfile"
	"github.com/gonzalop/noads/internal/blocklists"
	"github.com/gonzalop/noads/internal/trie"
	"github.com/miekg/dns"
)

//go:embed ui
var uiFiles embed.FS

const (
	recentSize  = 200
	maxListSize = 1 << 20 // largest list file the UI accepts
	maxPause    = 24 * time.Hour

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

	mu       sync.Mutex    // serializes changes to the files the UI writes
	checking chan struct{} // holds a token while a blocklist is checked
	srv      *http.Server
}

var (
	processAuthKeyOnce sync.Once
	processAuthKey     []byte
)

func getProcessAuthKey() []byte {
	processAuthKeyOnce.Do(func() {
		processAuthKey = make([]byte, 32)
		if _, err := rand.Read(processAuthKey); err != nil {
			panic("failed to generate auth key: " + err.Error())
		}
	})
	return processAuthKey
}

func newWebUI(na *NoAds, dir string) *webUI {
	u := &webUI{
		na:        na,
		dir:       dir,
		startedAt: time.Now().Round(0),
		hosts:     map[string]bool{"localhost": true},
		checking:  make(chan struct{}, 1),
		authKey:   getProcessAuthKey(),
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

func (u *webUI) start() error {
	if u.passwordErr != nil {
		log.Errorf("Web UI not started: cannot load its password: %v", u.passwordErr)
		return nil
	}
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
	if host, _, _ := net.SplitHostPort(u.na.uiAddr); !isLoopback(host) && u.password == "" {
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

// loadPassword resolves the web UI password using the following precedence:
// 1. $CREDENTIALS_DIRECTORY/noads_password (systemd LoadCredential/SetCredential)
// 2. $NOADS_PASSWORD_FILE (custom secret file path)
// 3. /run/secrets/noads_password (Docker/Podman secret mount)
// 4. $NOADS_PASSWORD (environment variable, e.g. from container --env-file)
// 5. <dir>/password (default password file in the state directory)
// It returns "" if no password is configured. A password file that exists
// but cannot be read, or a $NOADS_PASSWORD_FILE that does not exist, is an
// error: falling through would start the UI without the intended password.
func loadPassword(dir string) (string, error) {
	type source struct {
		path     string
		required bool // missing is an error, not "not configured"
	}
	var files []source
	if credDir := os.Getenv("CREDENTIALS_DIRECTORY"); credDir != "" {
		files = append(files, source{filepath.Join(credDir, "noads_password"), false})
	}
	if path := os.Getenv("NOADS_PASSWORD_FILE"); path != "" {
		files = append(files, source{path, true})
	}
	files = append(files, source{"/run/secrets/noads_password", false})
	for _, f := range files {
		if pw, err := readSecretFile(f.path); err == nil && pw != "" {
			return pw, nil
		} else if err != nil && (f.required || !errors.Is(err, fs.ErrNotExist)) {
			return "", err
		}
	}
	if pw := strings.TrimRight(os.Getenv("NOADS_PASSWORD"), "\r\n"); pw != "" {
		return pw, nil
	}
	if dir != "" {
		pw, err := readSecretFile(filepath.Join(dir, "password"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		return pw, nil
	}
	return "", nil
}

func readSecretFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

const (
	sessionCookieName = "noads_session"
	sessionDuration   = 7 * 24 * time.Hour
)

func (u *webUI) signSession(expiry int64) string {
	mac := hmac.New(sha256.New, u.authKey)
	fmt.Fprintf(mac, "%d:%s", expiry, u.password)
	return hex.EncodeToString(mac.Sum(nil))
}

func (u *webUI) verifySession(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	if time.Now().Unix() > exp {
		return false
	}
	sig, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	expectedHex := u.signSession(exp)
	expectedSig, err := hex.DecodeString(expectedHex)
	if err != nil {
		return false
	}
	return hmac.Equal(sig, expectedSig)
}

func (u *webUI) isAuthenticated(r *http.Request) bool {
	if u.password == "" {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	return u.verifySession(c.Value)
}

func (u *webUI) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !u.isAuthenticated(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

type authResponse struct {
	AuthRequired  bool   `json:"auth_required"`
	Authenticated bool   `json:"authenticated"`
	Hostname      string `json:"hostname,omitempty"`
}

func (u *webUI) handleAuth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, authResponse{
		AuthRequired:  u.password != "",
		Authenticated: u.isAuthenticated(r),
		Hostname:      u.hostname,
	})
}

type loginRequest struct {
	Password string `json:"password"`
}

func (u *webUI) handleLogin(w http.ResponseWriter, r *http.Request) {
	if u.password == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var req loginRequest
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	client := clientAddr(r)
	ok, retry := u.logins.try(time.Now(), client, func() bool {
		return subtle.ConstantTimeCompare([]byte(req.Password), []byte(u.password)) == 1
	})
	if retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((retry+time.Second-1)/time.Second)))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed logins, try again later"})
		return
	}
	if !ok {
		log.Warningf("Web UI: failed login from %s", client)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid password"})
		return
	}
	expiry := time.Now().Add(sessionDuration).Unix()
	token := fmt.Sprintf("%d.%s", expiry, u.signSession(expiry))
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionDuration.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

const (
	loginFreeFailures  = 5                   // failed logins a client may make before a lockout
	globalFreeFailures = 50                  // failed logins from all clients before a lockout
	maxLoginLockout    = time.Minute         // longest wait between attempts
	maxLoginClients    = 10000               // clients whose failures are remembered
	loginFailureMemory = 15 * time.Minute    // quiet time after which failures are forgotten
	knownClientMemory  = 30 * 24 * time.Hour // how long a successful login exempts a client
	maxKnownClients    = 1000                // clients remembered for a successful login
)

// failCount counts failed logins in a row. After free failures, logins are
// refused for 1s, doubling with each further failure up to maxLoginLockout.
// The count starts over after loginFailureMemory without failures.
type failCount struct {
	failures int
	last     time.Time // last failure
	until    time.Time
}

func (f *failCount) wait(now time.Time) time.Duration {
	if now.Before(f.until) {
		return f.until.Sub(now)
	}
	return 0
}

func (f *failCount) fail(now time.Time, free int) {
	if now.Sub(f.last) > loginFailureMemory {
		f.failures = 0
	}
	f.last = now
	f.failures++
	if n := f.failures - free; n >= 0 {
		f.until = now.Add(min(time.Second<<min(n, 6), maxLoginLockout))
	}
}

// loginLimiter slows down password guessing. Each client has its own count,
// so one guessing client does not lock out the others; a looser count over
// all clients stops guesses spread across many addresses. Clients that
// logged in recently are exempt from the global count, so an attacker
// cannot use it to keep the admin out.
type loginLimiter struct {
	mu      sync.Mutex
	global  failCount
	clients map[string]*failCount
	known   map[string]time.Time // last successful login per client
}

// try runs check unless client or everyone is locked out, and records the
// result. The lock is held across check, so parallel requests cannot all
// slip in before a failure is recorded. retry is non-zero when check did not
// run.
func (l *loginLimiter) try(now time.Time, client string, check func() bool) (ok bool, retry time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.clients[client]
	if c != nil {
		retry = c.wait(now)
	}
	if !l.isKnown(now, client) {
		retry = max(retry, l.global.wait(now))
	}
	if retry > 0 {
		return false, retry
	}
	if check() {
		// The global count is not reset: one login does not end an attack
		// from elsewhere. It decays instead (see failCount).
		delete(l.clients, client)
		l.addKnown(now, client)
		return true, 0
	}
	if c == nil {
		c = l.newClient(now, client)
	}
	c.fail(now, loginFreeFailures)
	l.global.fail(now, globalFreeFailures)
	return false, 0
}

func (l *loginLimiter) isKnown(now time.Time, client string) bool {
	t, ok := l.known[client]
	return ok && now.Sub(t) <= knownClientMemory
}

// addKnown remembers a successful login from client. When the table is full
// it forgets expired entries; if none have expired, client is not added
// (only logins with the password get here, so this does not happen in
// practice).
func (l *loginLimiter) addKnown(now time.Time, client string) {
	if l.known == nil {
		l.known = make(map[string]time.Time)
	}
	if _, ok := l.known[client]; !ok && len(l.known) >= maxKnownClients {
		for k, t := range l.known {
			if now.Sub(t) > knownClientMemory {
				delete(l.known, k)
			}
		}
		if len(l.known) >= maxKnownClients {
			return
		}
	}
	l.known[client] = now
}

// newClient starts a count for client. When the table is full it first
// forgets clients that are not locked out; if all are, it forgets them all,
// leaving the global count to hold off guesses meanwhile.
func (l *loginLimiter) newClient(now time.Time, client string) *failCount {
	if l.clients == nil {
		l.clients = make(map[string]*failCount)
	}
	if len(l.clients) >= maxLoginClients {
		for k, c := range l.clients {
			if c.wait(now) == 0 {
				delete(l.clients, k)
			}
		}
		if len(l.clients) >= maxLoginClients {
			clear(l.clients)
		}
	}
	c := &failCount{}
	l.clients[client] = c
	return c
}

// clientAddr is the address a login is counted against. X-Forwarded-For is
// trusted only from loopback, where a reverse proxy on this machine connects
// from; anyone else could fake it. Its last entry is the one that proxy
// added, as earlier ones come from the client.
func clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !isLoopback(host) {
		return host
	}
	xff := r.Header.Values("X-Forwarded-For")
	if len(xff) == 0 {
		return host
	}
	last := xff[len(xff)-1]
	if i := strings.LastIndexByte(last, ','); i >= 0 {
		last = last[i+1:]
	}
	if ip := net.ParseIP(strings.TrimSpace(last)); ip != nil {
		return ip.String()
	}
	return host
}

func (u *webUI) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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

func infoOf(s *source) sourceInfo {
	info := sourceInfo{ID: s.id, Name: s.Name(), Kind: s.kind.String(), Enabled: !s.disabled.Load(), Entries: s.entries.Load(), Blocked: s.blocked.Load()}
	if t := s.pauseEnd(); !t.IsZero() {
		t = t.UTC()
		info.PausedUntil = &t
	}
	info.Schedule = s.schedule()
	if info.Schedule == nil {
		info.Schedule = []window{}
	}
	info.ScheduledOff = s.schedOff.Load()
	info.Clients = s.scope.Load()
	now := time.Now()
	if t := nextChange(info.Schedule, now); !t.IsZero() {
		info.NextChangeClock = t.Format("15:04")
		if t.YearDay() != now.YearDay() || t.Year() != now.Year() {
			info.NextChangeClock = t.Format("Mon 15:04")
		}
		t = t.UTC()
		info.NextChange = &t
	}
	return info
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

func (u *webUI) handleStatus(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	zone, _ := now.Zone()
	mode := "zero"
	if bm := u.na.reg().blockMode.Load(); bm != nil && *bm != "" {
		mode = *bm
	}
	resp := statusResponse{Now: now.UTC(), Clock: now.Format("Mon 15:04"), Zone: zone, Hostname: u.hostname, TotalBlocked: u.na.reg().totalBlocked.Load(), SafeSearch: u.na.reg().safeSearch.Load(), RebindProtect: u.na.reg().rebindProtect.Load(), BlockMode: mode}
	resp.QueryLog = u.na.qlog != nil && u.na.qlog.logging()
	for _, s := range u.na.reg().all() {
		resp.Sources = append(resp.Sources, infoOf(s))
	}
	if ts := u.na.reg().loadedAt.Load(); ts != 0 {
		t := time.Unix(ts, 0).UTC()
		resp.Blocklist.LoadedAt = &t
	}
	if m := u.na.reg().tempAllow.Load(); m != nil && len(*m) > 0 {
		now := time.Now()
		resp.TempAllow = make(map[string]time.Time)
		for k, v := range *m {
			if v.After(now) {
				resp.TempAllow[k] = v.UTC()
			}
		}
	}
	if tr := u.na.reg().downloaded.tr.Load(); tr != nil {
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

// --- named lists and allow.domains ---

type listResponse struct {
	Content string `json:"content"`
	Version string `json:"version"`
}

type listRequest struct {
	Content string `json:"content"`
	// Version is the one returned by the last GET. A save is rejected if
	// the file changed since, so concurrent edits are not lost.
	Version string `json:"version"`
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
	// Read like CoreDNS reads it, so a file it cannot load is not
	// reported as covering the name.
	b := trie.NewBuilder()
	if _, err := trie.AddLines(strings.NewReader(content), b.Add, nil); err != nil {
		return nil, err
	}
	return b.Build(), nil
}

func version(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:16])
}

// listFile returns the file, relative to the blocklist directory, of the
// editable list named in the URL: "allow" or a named list's id.
func (u *webUI) listFile(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("list")
	if name == "custom" {
		return customHostsFile, true
	}
	s := u.na.reg().get(name)
	if s == nil || s.kind == kindDownloaded {
		writeError(w, http.StatusNotFound, "unknown list")
		return "", false
	}
	return listRel(s), true
}

func (u *webUI) handleGetList(w http.ResponseWriter, r *http.Request) {
	file, ok := u.listFile(w, r)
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
	file, ok := u.listFile(w, r)
	if !ok {
		return
	}
	var req listRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxListSize+4096)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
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
	if file == customHostsFile {
		if errs := validateCustomHosts(content); len(errs) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "some lines are not valid", "lines": errs})
			return
		}
	} else if errs := validateList(content); len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "some lines are not valid", "lines": errs})
		return
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.listFile(w, r); !ok { // deleted while the body was read
		return
	}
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
	path := filepath.Join(u.dir, file)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := writeFileAtomic(path, []byte(content)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if file == customHostsFile {
		if err := u.na.loadCustomHosts(u.dir); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, listResponse{Content: content, Version: version(content)})
}

func (u *webUI) handleAppendList(w http.ResponseWriter, r *http.Request) {
	file, ok := u.listFile(w, r)
	if !ok {
		return
	}
	if file == customHostsFile {
		writeError(w, http.StatusBadRequest, "cannot append a bare domain to custom hosts")
		return
	}
	var req struct {
		Domain string `json:"domain"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	domain := strings.TrimSpace(req.Domain)
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		writeError(w, http.StatusBadRequest, "empty domain")
		return
	}
	if errs := validateList(domain); len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": errs[0].Error})
		return
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.listFile(w, r); !ok {
		return
	}
	current, err := u.readList(file)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	lines := strings.Split(current, "\n")
	for _, l := range lines {
		for _, d := range trie.HostsLineDomains(l) {
			if strings.EqualFold(d, domain) {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already_present": true})
				return
			}
		}
	}

	newContent := current
	if newContent != "" && !strings.HasSuffix(newContent, "\n") {
		newContent += "\n"
	}
	newContent += domain + "\n"
	if len(newContent) > maxListSize {
		writeError(w, http.StatusRequestEntityTooLarge, "file too large")
		return
	}

	path := filepath.Join(u.dir, file)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := writeFileAtomic(path, []byte(newContent)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already_present": false, "version": version(newContent)})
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

// writeFileAtomic replaces path with data, readable by all, so no reader
// sees a half-written file, even after a crash.
func writeFileAtomic(path string, data []byte) error {
	return atomicfile.Write(path, bytes.NewReader(data), 0o644)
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

// --- pause, on/off and named lists ---

// handlePause pauses one source, or with no source every source that
// blocks. Zero minutes resumes; with no source it resumes all of them,
// including sources paused until resumed (disabled), as the web UI shows
// those as paused too. Pauses are saved, so they survive restarts.
func (u *webUI) handlePause(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int    `json:"minutes"`
		Source  string `json:"source"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	d := time.Duration(req.Minutes) * time.Minute
	if d < 0 || d > maxPause {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("minutes must be between 0 and %d", int(maxPause.Minutes())))
		return
	}
	var targets []*source
	if req.Source != "" {
		s := u.na.reg().get(req.Source)
		if s == nil {
			writeError(w, http.StatusBadRequest, "unknown source")
			return
		}
		targets = []*source{s}
	} else {
		for _, s := range u.na.reg().all() {
			if s.kind != kindAllow || d == 0 {
				targets = append(targets, s)
			}
		}
	}
	var until int64
	if d > 0 {
		until = time.Now().Add(d).UnixNano()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	resumeAll := d == 0 && req.Source == ""
	for _, s := range targets {
		s.pausedUntil.Store(until)
		if resumeAll {
			s.disabled.Store(false)
		}
		if d > 0 {
			log.Infof("Source %q paused from the web UI for %v", s.Name(), d)
		} else {
			log.Infof("Source %q resumed from the web UI", s.Name())
		}
	}
	// The pause applies even if saving fails; it is then lost on restart.
	if err := u.na.saveSettings(u.dir); err != nil {
		writeError(w, http.StatusInternalServerError, "applied, but not saved: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (u *webUI) handleTempAllow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain  string `json:"domain"`
		Minutes int    `json:"minutes"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		writeError(w, http.StatusBadRequest, "empty domain")
		return
	}
	if req.Minutes > 24*60 {
		writeError(w, http.StatusBadRequest, "minutes too large")
		return
	}
	var until time.Time
	if req.Minutes > 0 {
		until = time.Now().Add(time.Duration(req.Minutes) * time.Minute)
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if err := u.na.setTempAllow(u.dir, domain, until); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleCreateSource adds a named block list.
func (u *webUI) handleCreateSource(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	u.mu.Lock()
	s, err := u.na.createList(u.dir, req.Name)
	u.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	log.Infof("List %q created from the web UI", s.Name())
	writeJSON(w, http.StatusOK, infoOf(s))
}

// handleSource turns a source on or off and, for named lists, renames it.
// On/off is saved, so it survives restarts.
func (u *webUI) handleSource(w http.ResponseWriter, r *http.Request) {
	s := u.na.reg().get(r.PathValue("source"))
	if s == nil {
		writeError(w, http.StatusNotFound, "unknown source")
		return
	}
	var req struct {
		Enabled *bool   `json:"enabled"`
		Name    *string `json:"name"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.UnmarshalRead(r.Body, &req); err != nil || (req.Enabled == nil && req.Name == nil) {
		writeError(w, http.StatusBadRequest, `invalid request: want {"enabled": true|false} and/or {"name": "..."}`)
		return
	}
	if req.Name != nil && s.kind != kindList {
		writeError(w, http.StatusBadRequest, "only named lists can be renamed")
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.current(w, s) {
		return
	}
	if req.Name != nil {
		old := s.Name()
		if err := u.na.renameList(u.dir, s, *req.Name); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		log.Infof("List %q renamed to %q from the web UI", old, s.Name())
	}
	if req.Enabled != nil {
		was := !s.disabled.Load()
		s.disabled.Store(!*req.Enabled)
		if err := u.na.saveSettings(u.dir); err != nil {
			s.disabled.Store(!was) // keep memory and file in agreement
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		log.Infof("Source %q turned %s from the web UI", s.Name(), map[bool]string{true: "on", false: "off"}[*req.Enabled])
	}
	writeJSON(w, http.StatusOK, infoOf(s))
}

// handleSchedule sets the windows when a source is active; none means
// always.
func (u *webUI) handleSchedule(w http.ResponseWriter, r *http.Request) {
	s := u.na.reg().get(r.PathValue("source"))
	if s == nil {
		writeError(w, http.StatusNotFound, "unknown source")
		return
	}
	var req struct {
		Windows []window `json:"windows"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.current(w, s) {
		return
	}
	err := u.na.setSchedule(u.dir, s, req.Windows)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	log.Infof("Schedule of %q set from the web UI (%d windows)", s.Name(), len(req.Windows))
	writeJSON(w, http.StatusOK, infoOf(s))
}

// handleClients sets the clients a source applies to. No clients means
// every client.
func (u *webUI) handleClients(w http.ResponseWriter, r *http.Request) {
	s := u.na.reg().get(r.PathValue("source"))
	if s == nil {
		writeError(w, http.StatusNotFound, "unknown source")
		return
	}
	var req struct {
		Except  bool     `json:"except"`
		Clients []string `json:"clients"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	var sc *clientScope
	if strings.TrimSpace(strings.Join(req.Clients, "")) != "" {
		var err error
		if sc, err = parseClients(req.Clients, req.Except); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.current(w, s) {
		return
	}
	if err := u.na.setClients(u.dir, s, sc); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	n := 0
	if sc != nil {
		n = len(sc.Clients)
	}
	log.Infof("Clients of %q set from the web UI (%d clients)", s.Name(), n)
	writeJSON(w, http.StatusOK, infoOf(s))
}

// current reports whether s, looked up before taking u.mu, is still the
// source with its id. Another request may have deleted it, and a new list
// may have taken its id. The caller holds u.mu.
func (u *webUI) current(w http.ResponseWriter, s *source) bool {
	if u.na.reg().get(s.id) != s {
		writeError(w, http.StatusNotFound, "unknown source")
		return false
	}
	return true
}

// handleDeleteSource deletes a named list and its file.
func (u *webUI) handleDeleteSource(w http.ResponseWriter, r *http.Request) {
	s := u.na.reg().get(r.PathValue("source"))
	if s == nil || s.kind != kindList {
		writeError(w, http.StatusNotFound, "unknown list")
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.current(w, s) {
		return
	}
	err := u.na.deleteList(u.dir, s)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Infof("List %q deleted from the web UI", s.Name())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- check ---

type checkResponse struct {
	Domain  string `json:"domain"`
	Blocked bool   `json:"blocked"`
	// By is the id of the source that blocks it.
	By string `json:"by,omitempty"`
	// Loaded says, by source id, which loaded source covers the name,
	// whether or not that source is on. Saved says the same for the list
	// files, which CoreDNS loads on its next reload check.
	Loaded map[string]bool `json:"loaded"`
	Saved  map[string]bool `json:"saved"`
	// Client is the client checked for, empty for one that no client
	// scope names. Applies says, by source id, whether the source's
	// client scope covers it.
	Client  string          `json:"client,omitempty"`
	Applies map[string]bool `json:"applies"`
}

func (u *webUI) handleCheck(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	name = strings.TrimSuffix(name, ".")
	if _, ok := dns.IsDomainName(name); !ok || name == "" {
		writeError(w, http.StatusBadRequest, "not a valid domain name")
		return
	}
	var client netip.Addr
	if c := strings.TrimSpace(r.URL.Query().Get("client")); c != "" {
		p, err := parseClient(c)
		if err != nil || !p.IsSingleIP() {
			writeError(w, http.StatusBadRequest, "the client is not an IP address")
			return
		}
		client = p.Addr()
	}
	fqdn := dns.Fqdn(name)
	resp := checkResponse{Domain: name, Loaded: map[string]bool{}, Saved: map[string]bool{}, Applies: map[string]bool{}}
	if client.IsValid() {
		resp.Client = client.String()
	}
	if by := u.na.blockedBy(fqdn, client); by != nil {
		resp.Blocked, resp.By = true, by.id
	}
	for _, s := range u.na.reg().all() {
		resp.Applies[s.id] = s.appliesTo(client)
		if tr := s.tr.Load(); tr != nil {
			resp.Loaded[s.id] = tr.Search(fqdn)
		}
		if s.kind != kindDownloaded {
			if tr, err := u.listTrie(listRel(s)); err == nil {
				resp.Saved[s.id] = tr.Search(fqdn)
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- recently blocked ---

// handleRecent returns the blocked queries newer than ?after= (an id from a
// previous response), newest first, so the page can add only new rows.
// LastID is the newest id. Instance changes when CoreDNS restarts or
// reloads its Corefile (ids start over) and ClearID when the list is
// cleared; either means the page should start over.
func (u *webUI) handleRecent(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	entries, last, cleared := u.na.recent.since(after)
	notes := u.na.clientNotes()
	for i := range entries {
		entries[i].Note = notes[entries[i].Client]
		entries[i].Alias = u.na.resolveClientName(entries[i].Client)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"instance":      strconv.FormatInt(u.startedAt.UnixNano(), 10),
		"last_id":       last,
		"clear_id":      cleared,
		"size":          len(u.na.recent.buf),
		"entries":       entries,
		"total_blocked": u.na.reg().totalBlocked.Load(),
	})
}

// handleClearRecent empties the recently blocked list for every viewer.
func (u *webUI) handleClearRecent(w http.ResponseWriter, r *http.Request) {
	u.na.recent.clear()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type recentEntry struct {
	ID     uint64    `json:"id"` // increases by one per entry, from 1
	Time   time.Time `json:"time"`
	Name   string    `json:"name"`
	Via    string    `json:"via,omitempty"` // CNAME target that was blocked, if any
	Type   string    `json:"type"`
	Client string    `json:"client"`
	Alias  string    `json:"alias,omitempty"`
	Note   string    `json:"note,omitempty"`
	Source string    `json:"source"` // id of the source that blocked it
}

// recentLog keeps the last few blocked queries in a ring buffer.
type recentLog struct {
	mu   sync.Mutex
	buf  []recentEntry
	next int
	full bool
	seq  uint64 // id of the newest entry
	// clearID is seq at the last clear (0 if never), so pages can tell
	// that their rows were cleared.
	clearID uint64
}

func newRecentLog(n int) *recentLog { return &recentLog{buf: make([]recentEntry, n)} }

func (l *recentLog) add(name, via string, qtype uint16, client net.Addr, by string) {
	e := recentEntry{Time: time.Now().UTC(), Name: name, Via: via, Type: dns.TypeToString[qtype], Source: by}
	if ip := dnsClient(client); ip.IsValid() {
		e.Client = ip.String()
	} else if client != nil {
		e.Client = client.String()
		if host, _, err := net.SplitHostPort(e.Client); err == nil {
			e.Client = host
		}
	}
	l.mu.Lock()
	l.seq++
	e.ID = l.seq
	l.buf[l.next] = e
	l.next = (l.next + 1) % len(l.buf)
	if l.next == 0 {
		l.full = true
	}
	l.mu.Unlock()
}

// clear forgets all entries. Ids keep increasing.
func (l *recentLog) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	clear(l.buf)
	l.next, l.full = 0, false
	l.clearID = l.seq
}

// since returns the logged queries with an id above after, newest first,
// the id of the newest one and the clear id.
func (l *recentLog) since(after uint64) ([]recentEntry, uint64, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.next
	if l.full {
		n = len(l.buf)
	}
	out := []recentEntry{}
	for i := 1; i <= n; i++ {
		e := l.buf[(l.next-i+len(l.buf))%len(l.buf)]
		if e.ID <= after {
			break
		}
		out = append(out, e)
	}
	return out, l.seq, l.clearID
}

// --- query stats ---

// handleStats returns query counts over ?range= (1h, 24h, 7d or 30d,
// default 24h) from the query log, with enabled false when it is off.
func (u *webUI) handleStats(w http.ResponseWriter, r *http.Request) {
	if u.na.qlog == nil {
		writeJSON(w, http.StatusOK, statsResponse{})
		return
	}
	rng := r.URL.Query().Get("range")
	if rng == "" {
		rng = "24h"
	}
	st, ok := u.na.qlog.stats(rng, time.Now())
	if !ok {
		writeError(w, http.StatusBadRequest, "range must be 1h, 24h, 7d or 30d")
		return
	}
	notes := u.na.clientNotes()
	clients := make([]countEntry, len(st.TopClients)) // st is shared with the cache
	for i, c := range st.TopClients {
		c.Note = notes[c.Name]
		c.Alias = u.na.resolveClientName(c.Name)
		clients[i] = c
	}
	st.TopClients = clients
	st.Refresh = make(map[string]int64, len(statsRanges))
	for name, r := range statsRanges {
		st.Refresh[name] = int64(r.ttl / time.Second)
	}
	st.Exclude = []string{}
	if sc := u.na.qlog.exclude.Load(); sc != nil {
		st.Exclude = sc.Clients
	}
	st.Aliases = []string{}
	if al := u.na.reg().aliases.Load(); al != nil {
		st.Aliases = al.lines
	}
	st.Off = u.na.qlog.off.Load()
	if t := u.na.qlog.pauseEnd(); !t.IsZero() {
		st.PausedUntil = &t
	}
	writeJSON(w, http.StatusOK, st)
}

// handleQueryLogExclude sets the clients whose queries are not logged:
// {"clients": [lines of a client list]}; none logs every client.
func (u *webUI) handleQueryLogExclude(w http.ResponseWriter, r *http.Request) {
	l := u.na.qlog
	if l == nil {
		writeError(w, http.StatusConflict, "the Corefile has no querylog")
		return
	}
	var req struct {
		Clients []string `json:"clients"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	var sc *clientScope
	if strings.TrimSpace(strings.Join(req.Clients, "")) != "" {
		var err error
		if sc, err = parseClients(req.Clients, false); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	old := l.exclude.Load()
	l.exclude.Store(sc)
	if err := u.na.saveSettings(u.dir); err != nil {
		l.exclude.Store(old)
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	n := 0
	if sc != nil {
		n = len(sc.Clients)
	}
	log.Infof("Clients not to log set from the web UI (%d clients)", n)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleQueryLogAliases sets the client aliases:
// {"aliases": [lines of IP and alias]}; none clears them.
func (u *webUI) handleQueryLogAliases(w http.ResponseWriter, r *http.Request) {
	l := u.na.qlog
	if l == nil {
		writeError(w, http.StatusConflict, "the Corefile has no querylog")
		return
	}
	var req struct {
		Aliases []string `json:"aliases"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	al, err := parseAliases(req.Aliases)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	old := u.na.reg().aliases.Load()
	u.na.reg().aliases.Store(al)
	if err := u.na.saveSettings(u.dir); err != nil {
		u.na.reg().aliases.Store(old)
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	n := 0
	if al != nil {
		n = len(al.names)
	}
	log.Infof("Client aliases set from the web UI (%d aliases)", n)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleQueryLogDelete deletes the query history. Logging goes on.
func (u *webUI) handleQueryLogDelete(w http.ResponseWriter, r *http.Request) {
	l := u.na.qlog
	if l == nil {
		writeError(w, http.StatusConflict, "the Corefile has no querylog")
		return
	}
	err := l.deleteHistory()
	if err != nil {
		log.Errorf("Deleting the query history: %v", err)
		writeError(w, http.StatusInternalServerError, "not all of it was deleted: "+err.Error())
		return
	}
	u.na.recent.clear() // it shows recent queries too, with their clients
	log.Infof("Query history deleted from the web UI")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (u *webUI) handleSafeSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.na.reg().safeSearch.Store(req.Enabled)
	if err := u.na.saveSettings(u.dir); err != nil {
		log.Warningf("Could not save %s: %v", settingsFile, err)
	}
	log.Infof("SafeSearch set to %v from the web UI", req.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (u *webUI) handleRebind(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.na.reg().rebindProtect.Store(req.Enabled)
	if err := u.na.saveSettings(u.dir); err != nil {
		log.Warningf("Could not save %s: %v", settingsFile, err)
	}
	log.Infof("DNS rebinding protection set to %v from the web UI", req.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (u *webUI) handleBlockMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	mode := strings.ToLower(req.Mode)
	if mode != "zero" && mode != "nxdomain" && mode != "nodata" && mode != "default" {
		writeError(w, http.StatusBadRequest, "mode must be zero, nxdomain, or nodata")
		return
	}
	if mode == "default" {
		mode = "zero"
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.na.reg().blockMode.Store(&mode)
	if err := u.na.saveSettings(u.dir); err != nil {
		log.Warningf("Could not save %s: %v", settingsFile, err)
	}
	log.Infof("Block mode set to %q from the web UI", mode)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": mode})
}

// handleQueryLog stops or restarts logging: {"minutes": n} pauses it for
// n minutes, {"off": true} stops it until it is turned on again, and {}
// turns it on. Saved in sources.json, so it survives restarts.
func (u *webUI) handleQueryLog(w http.ResponseWriter, r *http.Request) {
	l := u.na.qlog
	if l == nil {
		writeError(w, http.StatusConflict, "the Corefile has no querylog")
		return
	}
	var req struct {
		Minutes int  `json:"minutes"`
		Off     bool `json:"off"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	d := time.Duration(req.Minutes) * time.Minute
	if d < 0 || d > maxPause || (req.Off && d > 0) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("minutes must be between 0 and %d, and not given with off", int(maxPause.Minutes())))
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var until int64
	switch {
	case req.Off:
		log.Infof("Query log turned off from the web UI")
	case d > 0:
		until = time.Now().Add(d).UnixNano()
		log.Infof("Query log paused from the web UI for %v", d)
	default:
		log.Infof("Query log turned on from the web UI")
	}
	l.off.Store(req.Off)
	l.pausedUntil.Store(until)
	// Like a source pause, it applies even if saving fails.
	if err := u.na.saveSettings(u.dir); err != nil {
		writeError(w, http.StatusInternalServerError, "applied, but not saved: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleQueries searches the query log, newest first: ?name= (part of a
// domain), ?client= (an IP address), ?result= (blocked, forwarded, allowed
// or signal) and ?before= (the next cursor of a previous response).
func (u *webUI) handleQueries(w http.ResponseWriter, r *http.Request) {
	if u.na.qlog == nil {
		writeJSON(w, http.StatusOK, searchResult{Entries: []logLine{}})
		return
	}
	p := r.URL.Query()
	q := searchQuery{
		Name:   strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Get("name")), ".")),
		Result: p.Get("result"),
		Before: p.Get("before"),
	}
	if len(q.Name) > 255 {
		writeError(w, http.StatusBadRequest, "name is too long")
		return
	}
	if c := strings.TrimSpace(p.Get("client")); c != "" {
		if ip := u.na.clientIP(c); ip != "" {
			c = ip
		}
		a, err := netip.ParseAddr(c)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is not an IP address", c))
			return
		}
		q.Client = a.Unmap().WithZone("").String()
	}
	if !searchResults[q.Result] {
		writeError(w, http.StatusBadRequest, "result must be blocked, forwarded, allowed, signal or safesearch")
		return
	}
	res, err := u.na.qlog.search(q, time.Now().Add(searchBudget))
	if errors.Is(err, errBadCursor) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	notes := u.na.clientNotes()
	for i := range res.Entries {
		res.Entries[i].Note = notes[res.Entries[i].Client]
		res.Entries[i].Alias = u.na.resolveClientName(res.Entries[i].Client)
	}
	if p.Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"noads-queries-%s.csv\"", time.Now().Format("2006-01-02-150405")))
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"Time", "Domain", "Type", "Client", "Alias", "Result", "Source", "Via", "DurationMs"})
		for _, e := range res.Entries {
			_ = cw.Write([]string{
				e.Time.Format(time.RFC3339Nano),
				e.Name,
				e.Type,
				e.Client,
				e.Alias,
				e.Result,
				e.Source,
				e.Via,
				strconv.FormatFloat(e.MS, 'f', 2, 64),
			})
		}
		cw.Flush()
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.MarshalWrite(w, v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// --- backup & restore ---

type backupData struct {
	Version    int               `json:"version"`
	Timestamp  time.Time         `json:"timestamp"`
	Sources    jsontext.Value    `json:"sources,omitempty"`
	Blocklists jsontext.Value    `json:"blocklists,omitempty"`
	Allow      string            `json:"allow,omitempty"`
	Custom     string            `json:"custom,omitempty"`
	Lists      map[string]string `json:"lists,omitempty"`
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

func (u *webUI) handleGetBackup(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	b := backupData{
		Version:   1,
		Timestamp: time.Now().UTC(),
		Lists:     make(map[string]string),
	}
	if data, err := os.ReadFile(filepath.Join(u.dir, settingsFile)); err == nil {
		b.Sources = data
	}
	if data, err := os.ReadFile(filepath.Join(u.dir, blocklistsFile)); err == nil {
		b.Blocklists = data
	}
	if data, err := os.ReadFile(filepath.Join(u.dir, allowFile)); err == nil {
		b.Allow = string(data)
	}
	if data, err := os.ReadFile(filepath.Join(u.dir, customHostsFile)); err == nil {
		b.Custom = string(data)
	}
	for _, s := range u.na.reg().all() {
		if s.kind == kindList {
			if data, err := os.ReadFile(listPath(u.dir, s)); err == nil {
				b.Lists[s.id] = string(data)
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"noads-backup-%s.json\"", time.Now().Format("2006-01-02-150405")))
	json.MarshalWrite(w, b)
}

func (u *webUI) handlePostBackup(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
	var b backupData
	if err := json.UnmarshalRead(r.Body, &b); err != nil {
		writeError(w, http.StatusBadRequest, "invalid backup JSON: "+err.Error())
		return
	}
	if b.Allow != "" {
		if errs := validateList(b.Allow); len(errs) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "allowlist contains invalid lines"})
			return
		}
	}
	if b.Custom != "" {
		if errs := validateCustomHosts(b.Custom); len(errs) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "custom hosts contains invalid lines"})
			return
		}
	}
	for id, content := range b.Lists {
		if !isSafeListID(id) {
			writeError(w, http.StatusBadRequest, "invalid list id: "+id)
			return
		}
		if errs := validateList(content); len(errs) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": fmt.Sprintf("list %s contains invalid lines", id)})
			return
		}
	}
	if len(b.Blocklists) > 0 {
		var bf blocklists.File
		if err := json.Unmarshal(b.Blocklists, &bf); err != nil {
			writeError(w, http.StatusBadRequest, "invalid blocklists JSON: "+err.Error())
			return
		}
		if err := blocklists.Validate(bf.Lists); err != nil {
			writeError(w, http.StatusUnprocessableEntity, "invalid blocklists: "+err.Error())
			return
		}
	}
	if len(b.Sources) > 0 {
		var s settings
		if err := json.Unmarshal(b.Sources, &s); err != nil {
			writeError(w, http.StatusBadRequest, "invalid sources JSON: "+err.Error())
			return
		}
		if s.Lists != nil {
			for _, l := range *s.Lists {
				if !isSafeListID(l.ID) {
					writeError(w, http.StatusBadRequest, "invalid list id in sources: "+l.ID)
					return
				}
			}
		}
		if s.BlockMode != "" && s.BlockMode != "zero" && s.BlockMode != "nxdomain" && s.BlockMode != "nodata" && s.BlockMode != "default" {
			writeError(w, http.StatusBadRequest, "invalid block_mode in sources: "+s.BlockMode)
			return
		}
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if b.Allow != "" {
		if err := writeFileAtomic(filepath.Join(u.dir, allowFile), []byte(b.Allow)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		_ = os.Remove(filepath.Join(u.dir, allowFile))
	}
	if b.Custom != "" {
		if err := writeFileAtomic(filepath.Join(u.dir, customHostsFile), []byte(b.Custom)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		_ = os.Remove(filepath.Join(u.dir, customHostsFile))
	}
	if entries, err := os.ReadDir(filepath.Join(u.dir, listsDir)); err == nil {
		for _, e := range entries {
			if id, ok := strings.CutSuffix(e.Name(), ".domains"); ok && !e.IsDir() {
				if _, keep := b.Lists[id]; !keep {
					_ = os.Remove(filepath.Join(u.dir, listsDir, e.Name()))
				}
			}
		}
	}
	if len(b.Lists) > 0 {
		os.MkdirAll(filepath.Join(u.dir, listsDir), 0755)
		for id, content := range b.Lists {
			if err := writeFileAtomic(filepath.Join(u.dir, listsDir, id+".domains"), []byte(content)); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	if len(b.Blocklists) > 0 {
		if err := writeFileAtomic(filepath.Join(u.dir, blocklistsFile), b.Blocklists); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		_ = os.Remove(filepath.Join(u.dir, blocklistsFile))
	}
	if len(b.Sources) > 0 {
		if err := writeFileAtomic(filepath.Join(u.dir, settingsFile), b.Sources); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		_ = os.Remove(filepath.Join(u.dir, settingsFile))
	}
	u.na.loadSettings(u.dir)
	u.na.loadUserLists(u.dir)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
