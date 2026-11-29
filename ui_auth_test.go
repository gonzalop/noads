package noads

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoadPassword(t *testing.T) {
	// Clean environment
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("NOADS_PASSWORD_FILE", "")
	t.Setenv("NOADS_PASSWORD", "")

	dir := t.TempDir()
	load := func(want string) {
		t.Helper()
		if pw, err := loadPassword(dir); err != nil || pw != want {
			t.Fatalf("loadPassword = %q, %v; want %q", pw, err, want)
		}
	}

	load("")

	// 1. Password file in state dir (<dir>/password)
	os.WriteFile(filepath.Join(dir, "password"), []byte("dir-secret\n"), 0600)
	load("dir-secret")

	// 2. Env variable overrides password file
	t.Setenv("NOADS_PASSWORD", "env-secret\n")
	load("env-secret")

	// 3. Secret file overrides env var
	f := filepath.Join(t.TempDir(), "pwfile")
	os.WriteFile(f, []byte("file-secret\r\n"), 0600)
	t.Setenv("NOADS_PASSWORD_FILE", f)
	load("file-secret")

	// 4. Systemd credential overrides secret file
	credDir := t.TempDir()
	os.WriteFile(filepath.Join(credDir, "noads_password"), []byte("cred-secret\n"), 0600)
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	load("cred-secret")

	// A credentials directory without noads_password is not an error.
	t.Setenv("CREDENTIALS_DIRECTORY", t.TempDir())
	load("file-secret")
}

func TestLoadPasswordFailsClosed(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("NOADS_PASSWORD_FILE", "")
	t.Setenv("NOADS_PASSWORD", "")

	// NOADS_PASSWORD_FILE names a file that is not there.
	t.Setenv("NOADS_PASSWORD_FILE", filepath.Join(t.TempDir(), "missing"))
	if _, err := loadPassword(t.TempDir()); err == nil {
		t.Error("missing NOADS_PASSWORD_FILE: no error")
	}
	t.Setenv("NOADS_PASSWORD_FILE", "")

	// The state dir's password is unreadable. A directory in its place fails
	// to read even as root, where file permissions would not.
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "password"), 0700)
	if _, err := loadPassword(dir); err == nil {
		t.Error("unreadable password file: no error")
	}

	// The UI does not start.
	na := &NoAds{recent: newRecentLog(3), uiAddr: "127.0.0.1:0"}
	na.loadSettings(dir)
	u := newWebUI(na, dir)
	if err := u.start(); err != nil || u.srv != nil {
		t.Errorf("start = %v, srv = %v; want the UI not started", err, u.srv)
	}
}

func TestUIAuth(t *testing.T) {
	u, h := newTestUI(t)

	// Without password: auth is not required
	w := do(h, http.MethodGet, "/api/auth", "")
	if w.Code != http.StatusOK {
		t.Fatalf("auth check: %d", w.Code)
	}
	var a authResponse
	json.Unmarshal(w.Body.Bytes(), &a)
	hn, _ := os.Hostname()
	if a.Hostname != strings.ToLower(hn) {
		t.Errorf("expected hostname %q, got %q", strings.ToLower(hn), a.Hostname)
	}
	if a.AuthRequired || !a.Authenticated {
		t.Errorf("expected no auth required, got %+v", a)
	}

	// Now configure a password
	u.password = "my-secret"

	// Unauthenticated checks
	w = do(h, http.MethodGet, "/api/auth", "")
	json.Unmarshal(w.Body.Bytes(), &a)
	if !a.AuthRequired || a.Authenticated {
		t.Errorf("expected auth required and not authenticated, got %+v", a)
	}
	if w := do(h, http.MethodGet, "/api/status", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("status without cookie: got %d, want 401", w.Code)
	}
	if w := do(h, http.MethodPut, "/api/lists/blocked", `{"content":"a.com","version":"1"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("put without cookie: got %d, want 401", w.Code)
	}

	// Login with invalid password
	if w := do(h, http.MethodPost, "/api/login", `{"password":"wrong"}`); w.Code != http.StatusUnauthorized {
		t.Errorf("login wrong: got %d, want 401", w.Code)
	}

	// Login with correct password
	w = do(h, http.MethodPost, "/api/login", `{"password":"my-secret"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("login ok: got %d, want 200", w.Code)
	}
	cookie := w.Result().Header.Get("Set-Cookie")
	if !strings.Contains(cookie, sessionCookieName+"=") {
		t.Fatalf("expected %s in Set-Cookie, got %q", sessionCookieName, cookie)
	}

	// Extract cookie value
	rawCookie := strings.Split(strings.Split(cookie, ";")[0], "=")[1]

	// Send authenticated request
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8053/api/status", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: rawCookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("authenticated status: got %d, want 200", rec.Code)
	}

	// Tampered cookie fails
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8053/api/status", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: rawCookie + "bad"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("tampered cookie: got %d, want 401", rec.Code)
	}

	// Expired cookie fails
	pastExp := time.Now().Add(-time.Hour).Unix()
	pastToken := fmt.Sprintf("%d.%s", pastExp, u.signSession(pastExp))
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8053/api/status", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: pastToken})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expired cookie: got %d, want 401", rec.Code)
	}

	// Logout clears cookie
	w = do(h, http.MethodPost, "/api/logout", "")
	if w.Code != http.StatusOK {
		t.Errorf("logout: got %d, want 200", w.Code)
	}
	clearedCookie := w.Result().Header.Get("Set-Cookie")
	if !strings.Contains(clearedCookie, "Max-Age=0") && !strings.Contains(clearedCookie, "Max-Age=-1") {
		t.Errorf("expected cleared cookie, got %q", clearedCookie)
	}
}

func TestLoginLimiter(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1000, 0)
	bad := func() bool { return false }
	good := func() bool { return true }

	for i := range loginFreeFailures - 1 {
		if ok, retry := l.try(now, "a", bad); ok || retry != 0 {
			t.Fatalf("failure %d: ok=%v retry=%v", i, ok, retry)
		}
	}
	// The last free failure starts a 1s lockout, for that client only.
	l.try(now, "a", bad)
	if _, retry := l.try(now, "a", good); retry != time.Second {
		t.Fatalf("locked out: retry = %v, want 1s", retry)
	}
	if ok, _ := l.try(now, "b", good); !ok {
		t.Fatal("another client was locked out too")
	}
	// Each further failure doubles the lockout, up to the maximum.
	want := time.Second
	for range 10 {
		now = now.Add(want)
		l.try(now, "a", bad)
		want = min(want*2, maxLoginLockout)
		if _, retry := l.try(now, "a", good); retry != want {
			t.Fatalf("retry = %v, want %v", retry, want)
		}
	}
	// A correct password after the lockout resets the count.
	now = now.Add(want)
	if ok, _ := l.try(now, "a", good); !ok {
		t.Fatal("correct password rejected after lockout")
	}
	if ok, retry := l.try(now, "a", bad); ok || retry != 0 {
		t.Fatalf("after reset: ok=%v retry=%v", ok, retry)
	}
}

func TestLoginLimiterGlobal(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1000, 0)
	// Failures spread over many clients, none of them locked out alone.
	for i := range globalFreeFailures {
		l.try(now, strconv.Itoa(i), func() bool { return false })
	}
	if _, retry := l.try(now, "new", func() bool { return true }); retry != time.Second {
		t.Fatalf("retry = %v, want 1s for everyone", retry)
	}
}

// TestLoginLimiterKnownClient checks that an attacker who keeps the global
// count locked cannot keep out a client that logged in before.
func TestLoginLimiterKnownClient(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1000, 0)
	bad := func() bool { return false }
	good := func() bool { return true }

	if ok, _ := l.try(now, "admin", good); !ok {
		t.Fatal("first login failed")
	}
	for i := range globalFreeFailures {
		l.try(now, strconv.Itoa(i), bad)
	}
	// One wrong guess a minute, from a new address each time, keeps the
	// global count locked for a whole day.
	for i := range 24 * 60 {
		now = now.Add(time.Minute)
		l.try(now, "attacker"+strconv.Itoa(i), bad)
		if _, retry := l.try(now, "stranger", good); retry == 0 {
			t.Fatalf("minute %d: an unknown client got past the global lockout", i)
		}
		if ok, _ := l.try(now, "admin", good); !ok {
			t.Fatalf("minute %d: known client locked out", i)
		}
	}
	// The exemption expires.
	now = now.Add(knownClientMemory + time.Minute)
	for i := range globalFreeFailures {
		l.try(now, "late"+strconv.Itoa(i), bad)
	}
	if _, retry := l.try(now, "admin", good); retry == 0 {
		t.Error("known client still exempt after knownClientMemory")
	}
}

func TestLoginLimiterForgetsOldFailures(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1000, 0)
	bad := func() bool { return false }
	for i := range globalFreeFailures - 1 {
		l.try(now, strconv.Itoa(i), bad)
	}
	for range loginFreeFailures - 1 {
		l.try(now, "a", bad)
	}
	// After a quiet period, the next failures start a new count.
	now = now.Add(loginFailureMemory + time.Second)
	l.try(now, "a", bad)
	l.try(now, "b", bad)
	if _, retry := l.try(now, "a", func() bool { return true }); retry != 0 {
		t.Errorf("retry = %v; old failures should have been forgotten", retry)
	}
}

func TestLoginLimiterTableFull(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1000, 0)
	for i := range maxLoginClients + 10 {
		now = now.Add(maxLoginLockout) // keeps the global count unlocked
		l.try(now, strconv.Itoa(i), func() bool { return false })
	}
	if len(l.clients) > maxLoginClients {
		t.Errorf("%d clients remembered, want at most %d", len(l.clients), maxLoginClients)
	}

	// Every remembered client is locked out: they are all forgotten, and
	// the global count still counts the new client's guess.
	l = loginLimiter{clients: map[string]*failCount{}}
	for i := range maxLoginClients {
		l.clients[strconv.Itoa(i)] = &failCount{until: now.Add(maxLoginLockout)}
	}
	l.try(now, "new", func() bool { return false })
	if len(l.clients) != 1 || l.clients["new"] == nil {
		t.Errorf("%d clients remembered, want only the new one", len(l.clients))
	}
	if l.global.failures != 1 {
		t.Errorf("global count = %d, want 1", l.global.failures)
	}
}

func TestClientAddr(t *testing.T) {
	for _, tc := range []struct {
		remote string
		xff    []string
		want   string
	}{
		{"192.0.2.1:5000", nil, "192.0.2.1"},
		{"192.0.2.1:5000", []string{"198.51.100.9"}, "192.0.2.1"}, // not from a local proxy
		{"127.0.0.1:5000", nil, "127.0.0.1"},
		{"127.0.0.1:5000", []string{"198.51.100.9"}, "198.51.100.9"},
		{"[::1]:5000", []string{"10.0.0.1, 198.51.100.9"}, "198.51.100.9"}, // last entry wins
		{"127.0.0.1:5000", []string{"10.0.0.1", "198.51.100.9"}, "198.51.100.9"},
		{"127.0.0.1:5000", []string{"junk"}, "127.0.0.1"},
		{"@", nil, "@"},
		{"@", []string{"198.51.100.9"}, "198.51.100.9"},
		{"@", []string{"10.0.0.1, 198.51.100.9"}, "198.51.100.9"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/login", nil)
		r.RemoteAddr = tc.remote
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := clientAddr(r); got != tc.want {
			t.Errorf("clientAddr(%s, %q) = %q, want %q", tc.remote, tc.xff, got, tc.want)
		}
	}
}

func TestLoginTooManyFailures(t *testing.T) {
	u, h := newTestUI(t)
	u.password = "my-secret"
	now := time.Now()
	u.now = func() time.Time { return now } // a slow run must not outlast the lockout
	for range loginFreeFailures {
		do(h, http.MethodPost, "/api/login", `{"password":"wrong"}`)
	}
	w := do(h, http.MethodPost, "/api/login", `{"password":"my-secret"}`)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
		t.Errorf("got %d, Retry-After %q; want 429, 1", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestLoginBodyLimit(t *testing.T) {
	u, h := newTestUI(t)
	u.password = "my-secret"
	tests := []struct {
		name       string
		body       string
		wantStatus int
	}{
		{
			name:       "valid payload within limit",
			body:       `{"password":"my-secret"}`,
			wantStatus: http.StatusOK,
		},
		{
			name:       "oversized payload rejected",
			body:       `{"password":"` + strings.Repeat("x", 2048) + `"}`,
			wantStatus: http.StatusBadRequest,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := do(h, http.MethodPost, "/api/login", tc.body)
			if w.Code != tc.wantStatus {
				t.Fatalf("POST /api/login status = %d, want %d", w.Code, tc.wantStatus)
			}
		})
	}
}

// Logging out revokes that session's token on the server, so a copy of the
// cookie stops working; other sessions stay logged in.
func TestLogoutRevokesSession(t *testing.T) {
	u, h := newTestUI(t)
	u.password = "my-secret"
	w := do(h, http.MethodPost, "/api/login", `{"password":"my-secret"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d", w.Code)
	}
	var token string
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			token = c.Value
		}
	}
	otherExp := time.Now().Add(time.Hour).Unix()
	other := fmt.Sprintf("%d.%s", otherExp, u.signSession(otherExp))

	withCookie := func(method, path, value string) int {
		req := httptest.NewRequest(method, "http://127.0.0.1:8053"+path, nil)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: value})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := withCookie(http.MethodGet, "/api/status", token); code != http.StatusOK {
		t.Fatalf("before logout: got %d, want 200", code)
	}
	if code := withCookie(http.MethodPost, "/api/logout", token); code != http.StatusOK {
		t.Fatalf("logout: got %d, want 200", code)
	}
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"replayed cookie", token, http.StatusUnauthorized},
		{"other session", other, http.StatusOK},
	} {
		if code := withCookie(http.MethodGet, "/api/status", tc.token); code != tc.want {
			t.Errorf("%s after logout: got %d, want %d", tc.name, code, tc.want)
		}
	}
}

// Revocation is keyed by the token text, so other encodings of the same
// expiry and signature must be refused rather than slip past it.
func TestRevokedSessionNonCanonicalEncodings(t *testing.T) {
	u, _ := newTestUI(t)
	u.password = "pw"
	exp := time.Now().Add(time.Hour).Unix()
	sig := u.signSession(exp)
	tok := strconv.FormatInt(exp, 10) + "." + sig
	if !u.verifySession(tok) {
		t.Fatal("fresh token refused")
	}
	revokeSession(tok, exp)
	for name, v := range map[string]string{
		"canonical":    tok,
		"plus sign":    "+" + tok,
		"leading zero": "0" + tok,
		"upper hex":    strconv.FormatInt(exp, 10) + "." + strings.ToUpper(sig),
	} {
		t.Run(name, func(t *testing.T) {
			if u.verifySession(v) {
				t.Fatalf("revoked session accepted as %q", v)
			}
		})
	}
}

// When the known-client table is full of recent logins, a new client is not
// remembered (so it gets no exemption from the global lockout), but expired
// entries are forgotten to make room.
func TestLoginLimiterKnownTableFull(t *testing.T) {
	now := time.Unix(1000, 0)
	good := func() bool { return true }
	fill := func(at time.Time) *loginLimiter {
		l := &loginLimiter{known: map[string]time.Time{}}
		for i := range maxKnownClients {
			l.known[strconv.Itoa(i)] = at
		}
		return l
	}

	l := fill(now)
	if ok, _ := l.try(now, "new", good); !ok {
		t.Fatal("login refused")
	}
	if l.isKnown(now, "new") || len(l.known) != maxKnownClients {
		t.Errorf("new client remembered in a full table (%d entries)", len(l.known))
	}

	l = fill(now.Add(-knownClientMemory - time.Second))
	l.try(now, "new", good)
	if !l.isKnown(now, "new") || len(l.known) != 1 {
		t.Errorf("expired entries not pruned: %d entries, new known=%v", len(l.known), l.isKnown(now, "new"))
	}
}

// Parallel wrong guesses from one client cannot all reach the password
// check before the lockout starts.
func TestLoginLimiterConcurrent(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1000, 0)
	var checked atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			l.try(now, "a", func() bool { checked.Add(1); return false })
		})
	}
	wg.Wait()
	if n := checked.Load(); n != loginFreeFailures {
		t.Errorf("%d guesses checked, want %d", n, loginFreeFailures)
	}
}
