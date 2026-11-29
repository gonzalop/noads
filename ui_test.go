package noads

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/gonzalop/noads/internal/trie"
	"github.com/miekg/dns"
)

func newTestUI(t *testing.T) (*webUI, http.Handler) {
	t.Helper()
	// Revocations are process-wide and tokens only differ by the second
	// they expire, so a token revoked by an earlier test (or run, under
	// -count or -shuffle) could match one this test logs in with.
	revokedSessions.Lock()
	clear(revokedSessions.m)
	revokedSessions.Unlock()
	b := trie.NewBuilder()
	b.Add("ads.example.com")
	dir := t.TempDir()
	na := &NoAds{recent: newRecentLog(3)}
	na.loadSettings(dir) // creates the "blocked" list
	setDownloaded(na, b.Build())
	na.addPlugin(test.NextHandler(dns.RcodeSuccess, nil))
	u := newWebUI(na, dir)
	return u, u.handler()
}

// blockedFile is the file of the first named list.
func blockedFile(u *webUI) string { return listPath(u.dir, u.na.reg().get(firstListID)) }

// srcInfo finds a source in a status response.
func srcInfo(st statusResponse, id string) sourceInfo {
	for _, s := range st.Sources {
		if s.ID == id {
			return s
		}
	}
	return sourceInfo{}
}

// do sends a request as the page itself would (same host, same origin).
func do(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:8053"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if method != http.MethodGet {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("bad JSON %q: %v", w.Body.String(), err)
	}
	return v
}

func TestUIServesPage(t *testing.T) {
	_, h := newTestUI(t)
	for _, p := range []string{"/", "/app.js"} {
		w := do(h, http.MethodGet, p, "")
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Errorf("GET %s: %d, %d bytes", p, w.Code, w.Body.Len())
		}
	}
}

func TestUIRejectsForeignHost(t *testing.T) {
	_, h := newTestUI(t)
	for host, want := range map[string]int{
		"127.0.0.1:8053":       http.StatusOK,
		"[::1]:8053":           http.StatusOK,
		"localhost:8053":       http.StatusOK,
		"evil.example.com":     http.StatusForbidden, // DNS rebinding
		"evil.example.com:853": http.StatusForbidden,
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("Host %q: got %d, want %d", host, w.Code, want)
		}
	}
}

func TestUIRejectsCrossSiteWrites(t *testing.T) {
	_, h := newTestUI(t)
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8053/api/pause", strings.NewReader(`{"minutes":5}`))
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST: got %d, want 403", w.Code)
	}
}

func TestUIStatusReadsBuildFiles(t *testing.T) {
	u, h := newTestUI(t)
	os.WriteFile(filepath.Join(u.dir, statusFile), []byte(`{"ok":false,"error":"boom"}`), 0644)
	if w := do(h, http.MethodPost, "/api/rebuild", ""); w.Code != http.StatusAccepted {
		t.Fatalf("rebuild: %d", w.Code)
	}
	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if !strings.Contains(string(st.LastBuild), "boom") {
		t.Errorf("last_build = %s", st.LastBuild)
	}
	if st.RebuildRequestedAt == nil {
		t.Error("rebuild_requested_at missing")
	}
}

func TestRecentLog(t *testing.T) {
	l := newRecentLog(3)
	if got, last, _ := l.since(0); len(got) != 0 || last != 0 {
		t.Fatalf("empty log returned %d entries, last %d", len(got), last)
	}
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5353}
	for _, n := range []string{"a.", "b.", "c.", "d."} {
		l.add(n, "", dns.TypeA, addr, "blocked")
	}
	got, last, _ := l.since(0)
	if len(got) != 3 || got[0].Name != "d." || got[2].Name != "b." || last != 4 || got[0].ID != 4 {
		t.Errorf("since(0) = %+v, %d; want d, c, b and 4", got, last)
	}
	if got, _, _ := l.since(2); len(got) != 2 || got[1].Name != "c." {
		t.Errorf("since(2) = %+v, want d, c", got)
	}
	if got, _, _ := l.since(4); len(got) != 0 {
		t.Errorf("since(4) = %+v, want none", got)
	}
	if got[0].Client != "192.0.2.1" || got[0].Type != "A" || got[0].Source != "blocked" {
		t.Errorf("entry = %+v", got[0])
	}
}

func TestUIStartStop(t *testing.T) {
	na := &NoAds{uiAddr: "127.0.0.1:0", recent: newRecentLog(1)}
	u := newWebUI(na, t.TempDir())
	if err := u.start(); err != nil {
		t.Fatal(err)
	}
	if err := u.stop(); err != nil {
		t.Fatal(err)
	}
	if err := u.stop(); err != nil { // second stop is a no-op
		t.Fatal(err)
	}
}

func TestUIStartStopUnix(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "ui.sock")
	na := &NoAds{uiAddr: "unix:" + sock, recent: newRecentLog(1)}
	u := newWebUI(na, dir)
	if err := u.start(); err != nil {
		t.Fatal(err)
	}
	defer u.stop()

	fi, err := os.Lstat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0660 {
		t.Fatalf("socket mode = %04o, want 0660", perm)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	// External Host headers (e.g. from a reverse proxy) are allowed over a Unix socket.
	resp, err := client.Get("http://noads.example.com/api/status")
	if err != nil {
		t.Fatalf("GET over unix socket: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// A second UI on the same active socket must fail without removing it.
	u2 := newWebUI(na, dir)
	if err := u2.start(); err == nil {
		u2.stop()
		t.Fatal("expected error starting second UI on active unix socket")
	}
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("active socket removed on conflict: %v", err)
	}

	if err := u.stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(sock); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("socket still exists after stop: err=%v", err)
	}

	// A stale socket left behind after a crash is replaced on start.
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()

	u3 := newWebUI(na, dir)
	if err := u3.start(); err != nil {
		t.Fatalf("start over stale socket: %v", err)
	}
	if err := u3.stop(); err != nil {
		t.Fatal(err)
	}

	// A regular file at the socket path must not be removed.
	reg := filepath.Join(dir, "regular")
	if err := os.WriteFile(reg, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	u4 := newWebUI(&NoAds{uiAddr: "unix:" + reg, recent: newRecentLog(1)}, dir)
	if err := u4.start(); err == nil {
		u4.stop()
		t.Fatal("expected error when socket path is a regular file")
	}
	if data, err := os.ReadFile(reg); err != nil || string(data) != "keep" {
		t.Fatalf("regular file modified or removed: %q, err=%v", data, err)
	}

	// A socket that cannot be dialed due to permissions must not be removed.
	if os.Geteuid() != 0 {
		noPerm := filepath.Join(dir, "noperm.sock")
		ln2, err := net.Listen("unix", noPerm)
		if err != nil {
			t.Fatal(err)
		}
		defer ln2.Close()
		if err := os.Chmod(noPerm, 0); err != nil {
			t.Fatal(err)
		}
		u5 := newWebUI(&NoAds{uiAddr: "unix:" + noPerm, recent: newRecentLog(1)}, dir)
		if err := u5.start(); err == nil {
			u5.stop()
			t.Fatal("expected error when dialing socket returns permission denied")
		}
		if _, err := os.Lstat(noPerm); err != nil {
			t.Fatalf("unconnectable socket was removed: %v", err)
		}
	}
}

func TestSetupUI(t *testing.T) {
	tests := []struct {
		input     string
		shouldErr bool
		addr      string
	}{
		{"noads {\n ui\n}", false, defaultUIAddr},
		{"noads {\n ui 127.0.0.1:9999\n}", false, "127.0.0.1:9999"},
		{"noads {\n ui unix:/run/noads/ui.sock\n}", false, "unix:/run/noads/ui.sock"},
		{"noads {\n ui unix:///run/noads/ui.sock\n}", false, "unix:///run/noads/ui.sock"},
		{"noads {\n ui unix:\n}", true, ""},
		{"noads {\n ui unix://\n}", true, ""},
		{"noads {\n ui nonsense\n}", true, ""},
		{"noads {\n ui 127.0.0.1:1 extra\n}", true, ""},
	}
	for _, tt := range tests {
		c := caddy.NewTestController("dns", tt.input)
		c.Next()
		na, _, _, err := parseNoAds(c)
		if tt.shouldErr {
			if err == nil {
				t.Errorf("%q: expected error", tt.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tt.input, err)
			continue
		}
		if na.uiAddr != tt.addr {
			t.Errorf("%q: addr %q, want %q", tt.input, na.uiAddr, tt.addr)
		}
	}
}

func TestUIStatusReload(t *testing.T) {
	u, h := newTestUI(t)
	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if st.Reload != nil {
		t.Errorf("reload reported without a reload interval: %+v", st.Reload)
	}

	u.na.reloadEvery = time.Minute
	u.na.lastCheck.Store(time.Now().Add(-20 * time.Second).UnixNano())
	st = decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if st.Reload == nil || st.Reload.EverySeconds != 60 {
		t.Fatalf("reload = %+v", st.Reload)
	}
	if left := time.Until(st.Reload.NextCheck); left < 30*time.Second || left > 41*time.Second {
		t.Errorf("next check in %v, want about 40s", left)
	}
}

func TestUIStatusIgnoresEmptyRebuildRequest(t *testing.T) {
	u, h := newTestUI(t)
	os.WriteFile(filepath.Join(u.dir, rebuildFile), nil, 0644)
	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if st.RebuildRequestedAt != nil {
		t.Errorf("empty rebuild.request reported as a request at %v", st.RebuildRequestedAt)
	}
}

func TestUIStatusIgnoresOldRebuildRequest(t *testing.T) {
	u, h := newTestUI(t)
	p := filepath.Join(u.dir, rebuildFile)
	os.WriteFile(p, []byte("request\n"), 0644)
	old := time.Now().Add(-5 * time.Minute)
	os.Chtimes(p, old, old)
	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if st.RebuildRequestedAt != nil {
		t.Errorf("old rebuild.request reported as a request at %v", st.RebuildRequestedAt)
	}
}

func TestUIRecentAfter(t *testing.T) {
	u, h := newTestUI(t)
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 53}
	u.na.recent.add("a.", "", dns.TypeA, addr, "lists")
	u.na.recent.add("b.", "", dns.TypeA, addr, "lists")

	type resp struct {
		LastID  uint64        `json:"last_id"`
		Size    int           `json:"size"`
		Entries []recentEntry `json:"entries"`
	}
	r := decode[resp](t, do(h, http.MethodGet, "/api/recent", ""))
	if r.LastID != 2 || len(r.Entries) != 2 || r.Size != 3 {
		t.Fatalf("first fetch = %+v", r)
	}
	u.na.recent.add("c.", "", dns.TypeA, addr, "blocked")
	r = decode[resp](t, do(h, http.MethodGet, "/api/recent?after=2", ""))
	if r.LastID != 3 || len(r.Entries) != 1 || r.Entries[0].Name != "c." {
		t.Errorf("after=2 = %+v", r)
	}
}

func TestUIClearRecent(t *testing.T) {
	u, h := newTestUI(t)
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 53}
	u.na.recent.add("a.", "", dns.TypeA, addr, "lists")
	u.na.recent.add("b.", "", dns.TypeA, addr, "lists")

	type resp struct {
		LastID  uint64        `json:"last_id"`
		ClearID uint64        `json:"clear_id"`
		Entries []recentEntry `json:"entries"`
	}
	if w := do(h, http.MethodPost, "/api/recent/clear", ""); w.Code != http.StatusOK {
		t.Fatalf("clear: %d %s", w.Code, w.Body)
	}
	r := decode[resp](t, do(h, http.MethodGet, "/api/recent", ""))
	if len(r.Entries) != 0 || r.LastID != 2 || r.ClearID != 2 {
		t.Errorf("after clear: %+v", r)
	}
	u.na.recent.add("c.", "", dns.TypeA, addr, "lists")
	r = decode[resp](t, do(h, http.MethodGet, "/api/recent", ""))
	if len(r.Entries) != 1 || r.Entries[0].ID != 3 || r.ClearID != 2 {
		t.Errorf("after a new block: %+v", r)
	}
}

func TestUIBlockedMetrics(t *testing.T) {
	u, h := newTestUI(t)
	req := &dns.Msg{}
	req.SetQuestion("ads.example.com.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	if _, err := u.na.ServeDNS(context.Background(), rec, req); err != nil {
		t.Fatal(err)
	}

	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if st.TotalBlocked != 1 {
		t.Errorf("TotalBlocked = %d, want 1", st.TotalBlocked)
	}
	src := srcInfo(st, "lists")
	if src.Blocked != 1 {
		t.Errorf("lists.Blocked = %v, want 1", src.Blocked)
	}

	type recentResp struct {
		TotalBlocked int64 `json:"total_blocked"`
	}
	rr := decode[recentResp](t, do(h, http.MethodGet, "/api/recent", ""))
	if rr.TotalBlocked != 1 {
		t.Errorf("recent total_blocked = %d, want 1", rr.TotalBlocked)
	}
}

func TestWriteJSONMarshalError(t *testing.T) {
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusOK, make(chan int))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want non-JSON error before headers", ct)
	}

	u, h := newTestUI(t)
	if err := os.WriteFile(filepath.Join(u.dir, settingsFile), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := do(h, http.MethodGet, "/api/backup", "")
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("GET /api/backup with corrupt sources.json: status = %d, want 500", w.Code)
	}
	if cd := w.Header().Get("Content-Disposition"); cd != "" {
		t.Fatalf("Content-Disposition = %q on 500 response, want empty", cd)
	}
}

func TestStatusConsistentNow(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	na.reloadEvery = time.Minute
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	na.lastCheck.Store(now.Add(-2 * time.Minute).UnixNano())
	na.reg().downloaded.pausedUntil.Store(now.Add(time.Nanosecond).UnixNano())
	m := map[string]time.Time{"temp.example": now.Add(time.Nanosecond)}
	na.reg().tempAllow.Store(&m)

	var resp statusResponse
	na.fillStatus(&resp, now)

	if _, ok := resp.TempAllow["temp.example"]; !ok {
		t.Error("temp.example missing when expiring after fixed now")
	}
	if src := srcInfo(resp, idDownloaded); src.PausedUntil == nil {
		t.Error("downloaded pause missing relative to fixed now")
	}
	if resp.Reload == nil || !resp.Reload.NextCheck.Equal(now) {
		t.Errorf("Reload.NextCheck = %v, want %v", resp.Reload, now)
	}
}
