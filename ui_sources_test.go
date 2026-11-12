package noads

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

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
