package noads

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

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

func (u *webUI) sessionMAC(expiry int64) []byte {
	mac := hmac.New(sha256.New, u.authKey)
	fmt.Fprintf(mac, "%d:%s", expiry, u.password)
	return mac.Sum(nil)
}

func (u *webUI) signSession(expiry int64) string {
	return hex.EncodeToString(u.sessionMAC(expiry))
}

// revokedSessions holds the tokens logged out before they expired. Tokens
// are signed with the process key, so this lives exactly as long as they do.
var revokedSessions = struct {
	sync.Mutex
	m map[string]int64 // token -> expiry
}{m: map[string]int64{}}

func revokeSession(token string, exp int64) {
	now := time.Now().Unix()
	revokedSessions.Lock()
	defer revokedSessions.Unlock()
	for t, e := range revokedSessions.m {
		if e < now {
			delete(revokedSessions.m, t)
		}
	}
	revokedSessions.m[token] = exp
}

func sessionRevoked(token string) bool {
	revokedSessions.Lock()
	defer revokedSessions.Unlock()
	_, ok := revokedSessions.m[token]
	return ok
}

// sessionExpiry returns the expiry of a correctly signed, unexpired token.
func (u *webUI) sessionExpiry(token string) (int64, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return 0, false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return 0, false
	}
	if time.Now().Unix() > exp {
		return 0, false
	}
	// Revocation is keyed by the token text, so the whole token must be
	// exactly what signSession produces: "+1", "01" or uppercase hex would
	// otherwise get a logged-out token past sessionRevoked.
	want := strconv.FormatInt(exp, 10) + "." + u.signSession(exp)
	return exp, hmac.Equal([]byte(token), []byte(want))
}

func (u *webUI) verifySession(token string) bool {
	_, ok := u.sessionExpiry(token)
	return ok && !sessionRevoked(token)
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
	ok, retry := u.logins.try(u.now(), client, func() bool {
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
// trusted only from loopback or a local unix socket ("@"), where a reverse
// proxy on this machine connects from; anyone else could fake it. Its last
// entry is the one that proxy added, as earlier ones come from the client.
func clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !isLoopback(host) && host != "@" {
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
	// Only signed tokens are remembered, so this cannot be used to fill memory.
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if exp, ok := u.sessionExpiry(c.Value); ok {
			revokeSession(c.Value, exp)
		}
	}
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
