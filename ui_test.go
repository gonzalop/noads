package noads

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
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

func TestUIExtraRoundTrip(t *testing.T) {
	u, h := newTestUI(t)

	w := do(h, http.MethodGet, "/api/lists/blocked", "")
	got := decode[listResponse](t, w)
	if got.Content != "" {
		t.Fatalf("expected empty content, got %q", got.Content)
	}

	body, _ := json.Marshal(listRequest{Content: "mine.example.org\r\n*.track.example", Version: got.Version})
	w = do(h, http.MethodPut, "/api/lists/blocked", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	saved := decode[listResponse](t, w)

	data, err := os.ReadFile(blockedFile(u))
	if err != nil {
		t.Fatal(err)
	}
	if want := "mine.example.org\n*.track.example\n"; string(data) != want {
		t.Errorf("file = %q, want %q", data, want)
	}

	// Saving again with the stale version must not overwrite the file.
	body, _ = json.Marshal(listRequest{Content: "other.example\n", Version: got.Version})
	if w = do(h, http.MethodPut, "/api/lists/blocked", string(body)); w.Code != http.StatusConflict {
		t.Errorf("stale version: got %d, want 409", w.Code)
	}
	body, _ = json.Marshal(listRequest{Content: "other.example\n", Version: saved.Version})
	if w = do(h, http.MethodPut, "/api/lists/blocked", string(body)); w.Code != http.StatusOK {
		t.Errorf("current version: got %d %s", w.Code, w.Body)
	}
}

func TestUIExtraValidation(t *testing.T) {
	u, h := newTestUI(t)
	content := "# comment\nok.example\n\nbad..example\n10.0.0.1 internal.example\n" + strings.Repeat("a", 64) + ".com\n"
	body, _ := json.Marshal(listRequest{Content: content, Version: version("")})
	w := do(h, http.MethodPut, "/api/lists/blocked", string(body))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("got %d, want 422", w.Code)
	}
	resp := decode[struct {
		Lines []lineError `json:"lines"`
	}](t, w)
	var lines []int
	for _, l := range resp.Lines {
		lines = append(lines, l.Line)
	}
	if len(lines) != 3 || lines[0] != 4 || lines[1] != 5 || lines[2] != 6 {
		t.Errorf("error lines = %v, want [4 5 6]", lines)
	}
	if data, _ := os.ReadFile(blockedFile(u)); len(data) != 0 {
		t.Errorf("invalid content was written: %q", data)
	}
}

func TestUIAppendList(t *testing.T) {
	u, h := newTestUI(t)
	// 1. Append valid domain to blocked list.
	w := do(h, http.MethodPost, "/api/lists/blocked/append", `{"domain":"ads.example.com."}`)
	if w.Code != http.StatusOK {
		t.Fatalf("append to blocked: got %d %s, want 200", w.Code, w.Body)
	}
	resp := decode[struct {
		Ok             bool `json:"ok"`
		AlreadyPresent bool `json:"already_present"`
	}](t, w)
	if !resp.Ok || resp.AlreadyPresent {
		t.Errorf("got %+v, want ok=true, already_present=false", resp)
	}
	data, _ := os.ReadFile(blockedFile(u))
	if !strings.Contains(string(data), "ads.example.com\n") {
		t.Errorf("file does not contain domain: %q", data)
	}

	// 2. Append same domain again -> already_present: true.
	w = do(h, http.MethodPost, "/api/lists/blocked/append", `{"domain":"ads.example.com"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("append again: got %d %s", w.Code, w.Body)
	}
	resp = decode[struct {
		Ok             bool `json:"ok"`
		AlreadyPresent bool `json:"already_present"`
	}](t, w)
	if !resp.AlreadyPresent {
		t.Errorf("expected already_present=true, got %+v", resp)
	}

	// 3. Append invalid domain -> 422.
	w = do(h, http.MethodPost, "/api/lists/blocked/append", `{"domain":"bad..example"}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid domain: got %d, want 422", w.Code)
	}

	// 4. Append to allowlist.
	w = do(h, http.MethodPost, "/api/lists/allow/append", `{"domain":"*.allowed.example"}`)
	if w.Code != http.StatusOK {
		t.Errorf("append to allow: got %d %s", w.Code, w.Body)
	}
	allowData, _ := os.ReadFile(filepath.Join(u.dir, allowFile))
	if !strings.Contains(string(allowData), "*.allowed.example\n") {
		t.Errorf("allow file does not contain domain: %q", allowData)
	}

	// 5. Append to unknown list -> 404.
	w = do(h, http.MethodPost, "/api/lists/nonexistent/append", `{"domain":"example.com"}`)
	if w.Code != http.StatusNotFound {
		t.Errorf("unknown list: got %d, want 404", w.Code)
	}

	// 6. Append to custom hosts -> 400.
	w = do(h, http.MethodPost, "/api/lists/custom/append", `{"domain":"example.com"}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("custom list append: got %d, want 400", w.Code)
	}
}

func TestUITempAllow(t *testing.T) {
	_, h := newTestUI(t)
	// Snooze ads.example.com for 15 minutes.
	w := do(h, http.MethodPost, "/api/tempallow", `{"domain":"ads.example.com","minutes":15}`)
	if w.Code != http.StatusOK {
		t.Fatalf("tempallow: got %d %s, want 200", w.Code, w.Body)
	}
	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if len(st.TempAllow) != 1 || st.TempAllow["ads.example.com"].IsZero() {
		t.Errorf("status temp_allow = %+v, want ads.example.com entry", st.TempAllow)
	}

	// Remove snooze.
	w = do(h, http.MethodPost, "/api/tempallow", `{"domain":"ads.example.com","minutes":0}`)
	if w.Code != http.StatusOK {
		t.Fatalf("remove tempallow: got %d %s", w.Code, w.Body)
	}
	st = decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if len(st.TempAllow) != 0 {
		t.Errorf("expected empty temp_allow after removal, got %+v", st.TempAllow)
	}
}

func TestUIBackupAndRestore(t *testing.T) {
	u, h := newTestUI(t)
	// Write allow and a custom list.
	do(h, http.MethodPost, "/api/lists/blocked/append", `{"domain":"bad.example.com"}`)
	do(h, http.MethodPost, "/api/lists/allow/append", `{"domain":"good.example.com"}`)

	// 1. GET /api/backup.
	w := do(h, http.MethodGet, "/api/backup", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/backup: got %d, want 200", w.Code)
	}
	var b backupData
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("json decode backup: %v", err)
	}
	if b.Version != 1 {
		t.Errorf("version = %d, want 1", b.Version)
	}
	if !strings.Contains(b.Allow, "good.example.com") {
		t.Errorf("backup allow does not contain good.example.com: %q", b.Allow)
	}
	if !strings.Contains(b.Lists["blocked"], "bad.example.com") {
		t.Errorf("backup blocked does not contain bad.example.com: %q", b.Lists["blocked"])
	}

	// 2. POST /api/backup (restore).
	b.Allow += "another.good.example\n"
	body, _ := json.Marshal(b)
	w = do(h, http.MethodPost, "/api/backup", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/backup: got %d %s", w.Code, w.Body)
	}
	allowData, _ := os.ReadFile(filepath.Join(u.dir, allowFile))
	if !strings.Contains(string(allowData), "another.good.example") {
		t.Errorf("restored allow file missing domain: %q", allowData)
	}

	// 3. Invalid list line rejected.
	bad := b
	bad.Allow = "invalid..domain"
	badBody, _ := json.Marshal(bad)
	w = do(h, http.MethodPost, "/api/backup", string(badBody))
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid domain line: got %d, want 422", w.Code)
	}

	// 4. Directory traversal in list ID rejected.
	bad = b
	bad.Lists = map[string]string{"../../etc/passwd": "domain.com"}
	badBody, _ = json.Marshal(bad)
	w = do(h, http.MethodPost, "/api/backup", string(badBody))
	if w.Code != http.StatusBadRequest {
		t.Errorf("path traversal list id: got %d, want 400", w.Code)
	}
}

func TestUIPause(t *testing.T) {
	u, h := newTestUI(t)
	query := func() int {
		req := &dns.Msg{}
		req.SetQuestion("ads.example.com.", dns.TypeA)
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		u.na.ServeDNS(context.Background(), rec, req)
		if rec.Msg == nil { // passed to the next plugin
			return 0
		}
		return len(rec.Msg.Answer)
	}
	if query() != 1 {
		t.Fatal("expected the domain to be blocked")
	}
	if w := do(h, http.MethodPost, "/api/pause", `{"minutes":5}`); w.Code != http.StatusOK {
		t.Fatalf("pause: %d %s", w.Code, w.Body)
	}
	if query() != 0 {
		t.Error("expected no block while paused")
	}
	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if srcInfo(st, "lists").PausedUntil == nil || srcInfo(st, "blocked").PausedUntil == nil || srcInfo(st, "allow").PausedUntil != nil {
		t.Errorf("status does not report the pause: %+v", st.Sources)
	}
	do(h, http.MethodPost, "/api/pause", `{"minutes":0}`)
	if query() != 1 {
		t.Error("expected blocking after resume")
	}
	if w := do(h, http.MethodPost, "/api/pause", `{"minutes":100000}`); w.Code != http.StatusBadRequest {
		t.Errorf("huge pause: got %d, want 400", w.Code)
	}
}

func TestUICheck(t *testing.T) {
	u, h := newTestUI(t)
	os.WriteFile(blockedFile(u), []byte("ads.example.com\n"), 0644)
	os.WriteFile(filepath.Join(u.dir, allowFile), []byte("*.example.com\n"), 0644)

	r := decode[checkResponse](t, do(h, http.MethodGet, "/api/check?domain=ADS.example.com.", ""))
	if !r.Blocked || r.By != "lists" || !r.Loaded["lists"] || r.Loaded["allow"] || !r.Saved["blocked"] || !r.Saved["allow"] {
		t.Errorf("ads.example.com: %+v", r)
	}
	r = decode[checkResponse](t, do(h, http.MethodGet, "/api/check?domain=example.com", ""))
	if r.Blocked || r.By != "" || r.Saved["blocked"] || !r.Saved["allow"] {
		t.Errorf("example.com: %+v", r)
	}
	// Once loaded, the allowlist wins.
	u.na.FromDir(u.dir)
	r = decode[checkResponse](t, do(h, http.MethodGet, "/api/check?domain=ads.example.com", ""))
	if r.Blocked || !r.Loaded["allow"] || !r.Loaded["blocked"] {
		t.Errorf("ads.example.com after load: %+v", r)
	}
	if w := do(h, http.MethodGet, "/api/check?domain=", ""); w.Code != http.StatusBadRequest {
		t.Errorf("empty domain: got %d", w.Code)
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

func TestSetupUI(t *testing.T) {
	tests := []struct {
		input     string
		shouldErr bool
		addr      string
	}{
		{"noads {\n ui\n}", false, defaultUIAddr},
		{"noads {\n ui 127.0.0.1:9999\n}", false, "127.0.0.1:9999"},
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

func TestUIAllowList(t *testing.T) {
	u, h := newTestUI(t)
	got := decode[listResponse](t, do(h, http.MethodGet, "/api/lists/allow", ""))
	body, _ := json.Marshal(listRequest{Content: "*.cdn.example.com\n", Version: got.Version})
	if w := do(h, http.MethodPut, "/api/lists/allow", string(body)); w.Code != http.StatusOK {
		t.Fatalf("PUT allow: %d %s", w.Code, w.Body)
	}
	data, _ := os.ReadFile(filepath.Join(u.dir, allowFile))
	if string(data) != "*.cdn.example.com\n" {
		t.Errorf("allow.domains = %q", data)
	}
	if data, _ := os.ReadFile(blockedFile(u)); len(data) != 0 {
		t.Errorf("saving the allowlist touched the blocked list: %q", data)
	}
	if w := do(h, http.MethodGet, "/api/lists/other", ""); w.Code != http.StatusNotFound {
		t.Errorf("unknown list: got %d, want 404", w.Code)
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

func TestUISources(t *testing.T) {
	u, h := newTestUI(t)
	blocked := func() bool { return u.na.isBlocked("ads.example.com.") }

	// Pause only the allowlist: nothing changes for a blocked name.
	if w := do(h, http.MethodPost, "/api/pause", `{"minutes":5,"source":"allow"}`); w.Code != http.StatusOK {
		t.Fatalf("pause allow: %d %s", w.Code, w.Body)
	}
	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if srcInfo(st, "allow").PausedUntil == nil || srcInfo(st, "lists").PausedUntil != nil {
		t.Errorf("sources = %+v", st.Sources)
	}
	saved := &NoAds{}
	saved.loadSettings(u.dir)
	if saved.src.allow.active() {
		t.Error("the pause was not saved to sources.json")
	}
	// Resume everything.
	do(h, http.MethodPost, "/api/pause", `{"minutes":0}`)
	saved = &NoAds{}
	saved.loadSettings(u.dir)
	if !saved.src.allow.active() {
		t.Error("resuming did not clear the saved pause")
	}
	if !u.na.reg().allow.active() {
		t.Error("allow still paused after resume all")
	}

	// Resume all also brings back sources paused until resumed.
	u.na.reg().downloaded.disabled.Store(true)
	do(h, http.MethodPost, "/api/pause", `{"minutes":0}`)
	if !u.na.reg().downloaded.active() {
		t.Error("resume all left a disabled source off")
	}

	// Turning the downloaded lists off unblocks, and is saved.
	if w := do(h, http.MethodPost, "/api/sources/lists", `{"enabled":false}`); w.Code != http.StatusOK {
		t.Fatalf("disable lists: %d %s", w.Code, w.Body)
	}
	if blocked() {
		t.Error("blocked with the lists off")
	}
	fresh := &NoAds{}
	fresh.loadSettings(u.dir)
	if fresh.src.downloaded.active() || !fresh.src.get(firstListID).active() || !fresh.src.allow.active() {
		t.Error("sources.json did not keep the lists off")
	}
	do(h, http.MethodPost, "/api/sources/lists", `{"enabled":true}`)
	if !blocked() {
		t.Error("not blocked after turning the lists back on")
	}

	for path, body := range map[string]string{
		"/api/sources/nope":  `{"enabled":true}`,
		"/api/sources/lists": `{}`,
	} {
		if w := do(h, http.MethodPost, path, body); w.Code == http.StatusOK {
			t.Errorf("POST %s %s: got 200", path, body)
		}
	}
	if w := do(h, http.MethodPost, "/api/pause", `{"minutes":5,"source":"nope"}`); w.Code != http.StatusBadRequest {
		t.Errorf("pause unknown source: got %d", w.Code)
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

func TestUINamedLists(t *testing.T) {
	u, h := newTestUI(t)

	w := do(h, http.MethodPost, "/api/sources", `{"name":"Social Media"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	created := decode[sourceInfo](t, w)
	if created.ID != "social-media" || created.Kind != "list" || !created.Enabled {
		t.Errorf("created %+v", created)
	}
	if w := do(h, http.MethodPost, "/api/sources", `{"name":"social media"}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("duplicate name: got %d", w.Code)
	}

	// Its list can be edited like the others, and blocks once loaded.
	got := decode[listResponse](t, do(h, http.MethodGet, "/api/lists/social-media", ""))
	body, _ := json.Marshal(listRequest{Content: "*.social.example\n", Version: got.Version})
	if w := do(h, http.MethodPut, "/api/lists/social-media", string(body)); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	u.na.FromDir(u.dir)
	r := decode[checkResponse](t, do(h, http.MethodGet, "/api/check?domain=www.social.example", ""))
	if !r.Blocked || r.By != "social-media" {
		t.Errorf("check: %+v", r)
	}

	if w := do(h, http.MethodPost, "/api/sources/social-media", `{"name":"Social"}`); w.Code != http.StatusOK {
		t.Errorf("rename: %d %s", w.Code, w.Body)
	}
	if w := do(h, http.MethodPost, "/api/sources/allow", `{"name":"Nope"}`); w.Code != http.StatusBadRequest {
		t.Errorf("renaming the allowlist: got %d", w.Code)
	}
	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	var order []string
	for _, s := range st.Sources {
		order = append(order, s.ID+"="+s.Name)
	}
	if strings.Join(order, ",") != "lists=Downloaded lists,blocked=Blocked domains,social-media=Social,allow=Allowed domains" {
		t.Errorf("status sources: %v", order)
	}

	if w := do(h, http.MethodDelete, "/api/sources/social-media", ""); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if u.na.isBlocked("www.social.example.") {
		t.Error("a deleted list still blocks")
	}
	if w := do(h, http.MethodGet, "/api/lists/social-media", ""); w.Code != http.StatusNotFound {
		t.Errorf("deleted list: got %d", w.Code)
	}
	for _, id := range []string{"allow", "lists", "nope"} {
		if w := do(h, http.MethodDelete, "/api/sources/"+id, ""); w.Code != http.StatusNotFound {
			t.Errorf("delete %s: got %d", id, w.Code)
		}
	}
	if w := do(h, http.MethodGet, "/api/lists/lists", ""); w.Code != http.StatusNotFound {
		t.Errorf("the downloaded lists are not editable: got %d", w.Code)
	}
}

// A request that looked a list up before another request deleted it, and
// a new list took its id, must not act on the new list.
func TestUIStaleSourceAfterIDReuse(t *testing.T) {
	u, h := newTestUI(t)
	created := decode[sourceInfo](t, do(h, http.MethodPost, "/api/sources", `{"name":"Temp"}`))
	stale := u.na.reg().get(created.ID)
	if w := do(h, http.MethodDelete, "/api/sources/"+created.ID, ""); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	again := decode[sourceInfo](t, do(h, http.MethodPost, "/api/sources", `{"name":"Temp"}`))
	if again.ID != created.ID {
		t.Fatalf("the new list got id %q, not %q, so this no longer tests id reuse", again.ID, created.ID)
	}
	if err := u.na.setSchedule(u.dir, stale, nil); !errors.Is(err, errUnknownSource) {
		t.Errorf("setSchedule(stale) = %v, want %v", err, errUnknownSource)
	}
	if err := u.na.setClients(u.dir, stale, nil); !errors.Is(err, errUnknownSource) {
		t.Errorf("setClients(stale) = %v, want %v", err, errUnknownSource)
	}
	if err := u.na.deleteList(u.dir, stale); !errors.Is(err, errUnknownSource) {
		t.Errorf("deleteList(stale) = %v, want %v", err, errUnknownSource)
	}
	if _, err := os.Stat(listPath(u.dir, u.na.reg().get(again.ID))); err != nil {
		t.Errorf("new list's file: %v", err)
	}
}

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

func TestSafeSearchAPI(t *testing.T) {
	u, h := newTestUI(t)

	if u.na.reg().safeSearch.Load() {
		t.Fatal("safeSearch initially enabled")
	}

	w := do(h, http.MethodPost, "/api/safesearch", `{"enabled":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/safesearch: %d %s", w.Code, w.Body)
	}
	if !u.na.reg().safeSearch.Load() {
		t.Fatal("safeSearch not enabled after POST")
	}

	fresh := &NoAds{}
	fresh.loadSettings(u.dir)
	if !fresh.reg().safeSearch.Load() {
		t.Fatal("safeSearch not saved to sources.json")
	}

	w = do(h, http.MethodPost, "/api/safesearch", `{"enabled":false}`)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/safesearch false: %d %s", w.Code, w.Body)
	}
	if u.na.reg().safeSearch.Load() {
		t.Fatal("safeSearch still enabled")
	}
}

func TestRebindAPI(t *testing.T) {
	u, h := newTestUI(t)

	if !u.na.reg().rebindProtect.Load() {
		t.Fatal("rebind not enabled by default")
	}

	w := do(h, http.MethodPost, "/api/rebind", `{"enabled":false}`)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/rebind false: %d %s", w.Code, w.Body)
	}
	if u.na.reg().rebindProtect.Load() {
		t.Fatal("rebind still enabled")
	}

	fresh := &NoAds{}
	fresh.loadSettings(u.dir)
	if fresh.reg().rebindProtect.Load() {
		t.Fatal("rebind off not saved to sources.json")
	}

	w = do(h, http.MethodPost, "/api/rebind", `{"enabled":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/rebind: %d %s", w.Code, w.Body)
	}
	if !u.na.reg().rebindProtect.Load() {
		t.Fatal("rebind not re-enabled")
	}
}

func TestCustomHostsAPI(t *testing.T) {
	u, h := newTestUI(t)

	w := do(h, http.MethodGet, "/api/lists/custom", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/lists/custom: %d %s", w.Code, w.Body)
	}
	var res listResponse
	json.UnmarshalRead(w.Body, &res)

	w = do(h, http.MethodPut, "/api/lists/custom", fmt.Sprintf(`{"content":"192.168.1.1 router.lan\n","version":%q}`, res.Version))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT /api/lists/custom: %d %s", w.Code, w.Body)
	}

	rrs, exists := u.na.lookupCustom("router.lan.", dns.TypeA, dns.ClassINET)
	if !exists || len(rrs) != 1 {
		t.Fatalf("expected custom record loaded, got exists=%v, len=%d", exists, len(rrs))
	}

	json.UnmarshalRead(w.Body, &res)
	w = do(h, http.MethodPut, "/api/lists/custom", fmt.Sprintf(`{"content":"not-an-ip router.lan\n","version":%q}`, res.Version))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PUT invalid: expected 422, got %d", w.Code)
	}
}

func TestBlockModeAPI(t *testing.T) {
	u, h := newTestUI(t)

	w := do(h, http.MethodPost, "/api/blockmode", `{"mode":"nxdomain"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/blockmode: %d %s", w.Code, w.Body)
	}
	if bm := u.na.reg().blockMode.Load(); bm == nil || *bm != "nxdomain" {
		t.Fatalf("expected nxdomain, got %v", bm)
	}

	fresh := &NoAds{}
	fresh.loadSettings(u.dir)
	if bm := fresh.reg().blockMode.Load(); bm == nil || *bm != "nxdomain" {
		t.Fatalf("expected nxdomain in sources.json, got %v", bm)
	}

	w = do(h, http.MethodPost, "/api/blockmode", `{"mode":"invalid"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", w.Code)
	}
}

func TestUIBackupValidationAndStateReset(t *testing.T) {
	u, h := newTestUI(t)
	bm := "nxdomain"
	u.na.reg().blockMode.Store(&bm)
	do(h, http.MethodPost, "/api/temp-allow", `{"domain":"ads.example.com"}`)
	do(h, http.MethodPost, "/api/lists/allow/append", `{"domain":"keep.example.com"}`)
	do(h, http.MethodPost, "/api/lists/blocked/append", `{"domain":"later.example.com"}`)

	bad := []struct {
		name string
		body string
	}{
		{"traversal-id", `{"sources":{"lists":[{"id":"../../escape","name":"x"}]}}`},
		{"reserved-id-custom", `{"sources":{"lists":[{"id":"custom","name":"Custom"}]}}`},
		{"reserved-id-blocklists", `{"sources":{"lists":[{"id":"blocklists","name":"Blocklists"}]}}`},
		{"bad-blocklist-scheme", `{"blocklists":{"lists":[{"url":"file:///etc/passwd"}]}}`},
		{"bad-blocklist-json", `{"blocklists":"not-an-object"}`},
		{"bad-sources-blockmode", `{"sources":{"block_mode":"bogus"}}`},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			w := do(h, http.MethodPost, "/api/backup", tc.body)
			if w.Code < 400 || w.Code >= 500 {
				t.Fatalf("status = %d, want 4xx: %s", w.Code, w.Body.String())
			}
		})
	}

	w := do(h, http.MethodPost, "/api/backup", `{"sources":{"lists":[{"id":"blocked","name":"Blocked"}]}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("valid restore status = %d: %s", w.Code, w.Body.String())
	}
	if got := u.na.reg().blockMode.Load(); got != nil && *got != "" {
		t.Errorf("stale blockMode %q survived restore", *got)
	}
	if got := u.na.reg().tempAllow.Load(); got != nil && len(*got) > 0 {
		t.Errorf("stale tempAllow %v survived restore", *got)
	}
	if _, err := os.Stat(filepath.Join(u.dir, allowFile)); !os.IsNotExist(err) {
		t.Errorf("omitted allow.domains survived restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(u.dir, listsDir, "blocked.domains")); !os.IsNotExist(err) {
		t.Errorf("omitted blocked.domains survived restore: %v", err)
	}
}

func TestReservedListIDsAndLongCustomHostsLine(t *testing.T) {
	u, h := newTestUI(t)
	for _, tc := range []struct{ in, want string }{
		{"Custom", "custom-2"},
		{"Blocklists", "blocklists-2"},
		{"Allow", "allow-2"},
		{"Lists", "lists-2"},
	} {
		if got := u.na.newListID(tc.in); got != tc.want {
			t.Errorf("newListID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	longLine := "1.2.3.4 " + strings.Repeat("a", 70_000) + ".example\n"
	if errs := validateCustomHosts(longLine); len(errs) == 0 {
		t.Fatal("validateCustomHosts accepted >64KB line without error")
	}

	w := do(h, http.MethodGet, "/api/lists/custom", "")
	var res listResponse
	json.UnmarshalRead(w.Body, &res)
	body, _ := json.Marshal(listRequest{Content: longLine, Version: res.Version})
	w = do(h, http.MethodPut, "/api/lists/custom", string(body))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PUT /api/lists/custom with >64KB line: got %d, want 422", w.Code)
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

func TestUIWriteSaveFailureRollsBackAndReturns500(t *testing.T) {
	u, h := newTestUI(t)
	u.na.qlog = newQueryLog(time.Hour)
	u.na.qlog.dir = t.TempDir()
	// Use a regular file as dir so settings saves and list directory creation fail with ENOTDIR.
	notDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	u.dir = notDir

	if w := do(h, http.MethodPost, "/api/pause", `{"minutes":5}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/pause status = %d, want 500: %s", w.Code, w.Body)
	}
	if !u.na.reg().downloaded.pauseEnd().IsZero() {
		t.Error("pause stayed active after save failure")
	}

	if w := do(h, http.MethodPost, "/api/querylog", `{"off":true,"minutes":0}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/querylog status = %d, want 500: %s", w.Code, w.Body)
	}
	if u.na.qlog.off.Load() {
		t.Error("querylog off stayed set after save failure")
	}

	if w := do(h, http.MethodPost, "/api/safesearch", `{"enabled":true}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/safesearch status = %d, want 500: %s", w.Code, w.Body)
	}
	if u.na.reg().safeSearch.Load() {
		t.Error("safeSearch stayed enabled after save failure")
	}

	if w := do(h, http.MethodPost, "/api/rebind", `{"enabled":false}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/rebind status = %d, want 500: %s", w.Code, w.Body)
	}
	if !u.na.reg().rebindProtect.Load() {
		t.Error("rebindProtect stayed disabled after save failure")
	}

	if w := do(h, http.MethodPost, "/api/blockmode", `{"mode":"nxdomain"}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/blockmode status = %d, want 500: %s", w.Code, w.Body)
	}
	if bm := u.na.reg().blockMode.Load(); bm != nil {
		t.Errorf("blockMode = %q after save failure, want nil", *bm)
	}

	if w := do(h, http.MethodPut, "/api/sources/lists/schedule", `{"windows":[{"days":[1],"from":"09:00","to":"17:00"}]}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("PUT schedule save failure status = %d, want 500: %s", w.Code, w.Body)
	}
	if w := do(h, http.MethodPost, "/api/sources", `{"name":"Gaming"}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/sources mkdir failure status = %d, want 500: %s", w.Code, w.Body)
	}
}

func TestUIValidationAndMaxBytes(t *testing.T) {
	_, h := newTestUI(t)

	oversizedList := fmt.Sprintf(`{"content":%q,"version":"v"}`, strings.Repeat("a", maxListSize+8192))
	if w := do(h, http.MethodPut, "/api/lists/blocked", oversizedList); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("PUT oversized list status = %d, want 413", w.Code)
	}
	if w := do(h, http.MethodPost, "/api/sources", `{"name":"`+strings.Repeat("x", 2048)+`"}`); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("POST oversized source status = %d, want 413", w.Code)
	}
	if w := do(h, http.MethodPost, "/api/lists/blocked/append", `{"domain":""}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("POST append empty domain status = %d, want 422", w.Code)
	}
	if w := do(h, http.MethodPost, "/api/tempallow", `{"domain":""}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("POST tempallow empty domain status = %d, want 422", w.Code)
	}
	if w := do(h, http.MethodPost, "/api/tempallow", `{"domain":"."}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("POST tempallow dot domain status = %d, want 422", w.Code)
	}
	if w := do(h, http.MethodPost, "/api/tempallow", `{"domain":"ads.example.com","minutes":-1}`); w.Code != http.StatusBadRequest {
		t.Errorf("POST tempallow negative minutes status = %d, want 400", w.Code)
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

func TestUIBackupRestoreOutlivesTimeouts(t *testing.T) {
	_, h := newTestUI(t)
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ReadTimeout = 100 * time.Millisecond
	srv.Config.WriteTimeout = 100 * time.Millisecond
	srv.Start()
	defer srv.Close()

	pr, pw := io.Pipe()
	go func() {
		_, _ = io.WriteString(pw, `{"allow":"`)
		time.Sleep(250 * time.Millisecond)
		_, _ = io.WriteString(pw, `ok.example\n"}`)
		pw.Close()
	}()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/backup", pr)
	req.Host = "127.0.0.1:8053"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /api/backup: %v", err)
	}
	defer resp.Body.Close()
	var body struct {
		OK bool `json:"ok"`
	}
	if err := json.UnmarshalRead(resp.Body, &body); err != nil || resp.StatusCode != http.StatusOK || !body.OK {
		t.Errorf("POST /api/backup: status=%d ok=%v err=%v", resp.StatusCode, body.OK, err)
	}
}
