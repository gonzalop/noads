package noads

import (
	"context"
	"encoding/json"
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
	"github.com/gonzalop/noads/trie"
	"github.com/miekg/dns"
)

func newTestUI(t *testing.T) (*webUI, http.Handler) {
	t.Helper()
	b := trie.NewBuilder()
	b.Add("ads.example.com")
	na := &NoAds{recent: newRecentLog(3)}
	na.blocked.Store(b.Build())
	na.AddPlugin(test.NextHandler(dns.RcodeSuccess, nil))
	u := newWebUI(na, t.TempDir())
	return u, u.handler()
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

	w := do(h, http.MethodGet, "/api/lists/block", "")
	got := decode[listResponse](t, w)
	if got.Content != "" {
		t.Fatalf("expected empty content, got %q", got.Content)
	}

	body, _ := json.Marshal(listRequest{Content: "mine.example.org\r\n*.track.example", Version: got.Version, Rebuild: true})
	w = do(h, http.MethodPut, "/api/lists/block", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	saved := decode[listResponse](t, w)

	data, err := os.ReadFile(filepath.Join(u.dir, extraFile))
	if err != nil {
		t.Fatal(err)
	}
	if want := "mine.example.org\n*.track.example\n"; string(data) != want {
		t.Errorf("file = %q, want %q", data, want)
	}
	if _, err := os.Stat(filepath.Join(u.dir, rebuildFile)); err != nil {
		t.Errorf("rebuild was not requested: %v", err)
	}

	// Saving again with the stale version must not overwrite the file.
	body, _ = json.Marshal(listRequest{Content: "other.example\n", Version: got.Version})
	if w = do(h, http.MethodPut, "/api/lists/block", string(body)); w.Code != http.StatusConflict {
		t.Errorf("stale version: got %d, want 409", w.Code)
	}
	body, _ = json.Marshal(listRequest{Content: "other.example\n", Version: saved.Version})
	if w = do(h, http.MethodPut, "/api/lists/block", string(body)); w.Code != http.StatusOK {
		t.Errorf("current version: got %d %s", w.Code, w.Body)
	}
}

func TestUIExtraValidation(t *testing.T) {
	u, h := newTestUI(t)
	content := "# comment\nok.example\n\nbad..example\n10.0.0.1 internal.example\n" + strings.Repeat("a", 64) + ".com\n"
	body, _ := json.Marshal(listRequest{Content: content, Version: version("")})
	w := do(h, http.MethodPut, "/api/lists/block", string(body))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("got %d, want 422", w.Code)
	}
	resp := decode[struct{ Lines []lineError }](t, w)
	var lines []int
	for _, l := range resp.Lines {
		lines = append(lines, l.Line)
	}
	if len(lines) != 3 || lines[0] != 4 || lines[1] != 5 || lines[2] != 6 {
		t.Errorf("error lines = %v, want [4 5 6]", lines)
	}
	if _, err := os.Stat(filepath.Join(u.dir, extraFile)); !os.IsNotExist(err) {
		t.Errorf("invalid content was written")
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
	if st.PausedUntil == nil {
		t.Error("status does not report the pause")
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
	os.WriteFile(filepath.Join(u.dir, extraFile), []byte("ads.example.com\n"), 0644)
	os.WriteFile(filepath.Join(u.dir, allowFile), []byte("*.example.com\n"), 0644)

	type checkResp struct {
		Blocked bool `json:"blocked"`
		InBlock bool `json:"in_block"`
		InAllow bool `json:"in_allow"`
	}
	r := decode[checkResp](t, do(h, http.MethodGet, "/api/check?domain=ADS.example.com.", ""))
	if !r.Blocked || !r.InBlock || !r.InAllow {
		t.Errorf("ads.example.com: %+v", r)
	}
	r = decode[checkResp](t, do(h, http.MethodGet, "/api/check?domain=example.com", ""))
	if r.Blocked || r.InBlock || !r.InAllow {
		t.Errorf("example.com: %+v", r)
	}
	r = decode[checkResp](t, do(h, http.MethodGet, "/api/check?domain=example.org", ""))
	if r.Blocked || r.InBlock || r.InAllow {
		t.Errorf("example.org: %+v", r)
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
	if got := l.entries(); len(got) != 0 {
		t.Fatalf("empty log returned %d entries", len(got))
	}
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5353}
	for _, n := range []string{"a.", "b.", "c.", "d."} {
		l.add(n, dns.TypeA, addr)
	}
	got := l.entries()
	if len(got) != 3 || got[0].Name != "d." || got[2].Name != "b." {
		t.Errorf("entries = %+v, want d, c, b", got)
	}
	if got[0].Client != "192.0.2.1" || got[0].Type != "A" {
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
	if _, err := os.Stat(filepath.Join(u.dir, extraFile)); !os.IsNotExist(err) {
		t.Error("saving the allowlist touched extra.domains")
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
	if len(st.ListsModified) != 0 {
		t.Errorf("lists_modified = %v, want empty", st.ListsModified)
	}

	u.na.reloadEvery = time.Minute
	u.na.lastCheck.Store(time.Now().Add(-20 * time.Second).UnixNano())
	os.WriteFile(filepath.Join(u.dir, allowFile), []byte("a.example\n"), 0644)
	st = decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if st.Reload == nil || st.Reload.EverySeconds != 60 {
		t.Fatalf("reload = %+v", st.Reload)
	}
	if left := time.Until(st.Reload.NextCheck); left < 30*time.Second || left > 41*time.Second {
		t.Errorf("next check in %v, want about 40s", left)
	}
	if _, ok := st.ListsModified["allow"]; !ok {
		t.Errorf("lists_modified = %v, want allow", st.ListsModified)
	}
}
