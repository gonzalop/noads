package noads

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// newTestNoAds returns a plugin with its sources loaded from dir, as
// setup does at startup.
func newTestNoAds(t *testing.T, dir string) *NoAds {
	t.Helper()
	na := &NoAds{}
	na.loadSettings(dir)
	na.FromDir(dir)
	return na
}

func idOf(s *source) string {
	if s == nil {
		return ""
	}
	return s.id
}

func TestBlockedBySources(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("# comment\n*.wild.example\nads.example\n0.0.0.0 h1.example h2.example\n"), 0644)
	os.WriteFile(filepath.Join(dir, extraFile), []byte("mine.example\n"), 0644) // migrated into "blocked"
	os.WriteFile(filepath.Join(dir, allowFile), []byte("cdn.wild.example\n# comment\n*.ok.wild.example\n"), 0644)
	na := newTestNoAds(t, dir)
	social, err := na.createList(dir, "Social Media")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(listPath(dir, social), []byte("*.social.example\n"), 0644)
	na.FromDir(dir)

	tests := map[string]string{
		"ads.example.":          idDownloaded,
		"x.wild.example.":       idDownloaded,
		"cdn.wild.example.":     "",
		"img.cdn.wild.example.": idDownloaded,
		"a.ok.wild.example.":    "",
		"mine.example.":         firstListID,
		"www.social.example.":   "social-media",
		"h2.example.":           idDownloaded,
		"other.example.":        "",
	}
	for name, want := range tests {
		if got := idOf(na.blockedBy(name, netip.Addr{})); got != want {
			t.Errorf("blockedBy(%q) = %q, want %q", name, got, want)
		}
	}

	// Comments are skipped and hosts-file lines give one entry per domain.
	for id, want := range map[string]int64{idDownloaded: 4, firstListID: 1, "social-media": 1, idAllow: 2} {
		if got := na.reg().get(id).entries.Load(); got != want {
			t.Errorf("%s entries = %d, want %d", id, got, want)
		}
	}

	// Allowlist off: its exemptions stop applying.
	na.reg().allow.disabled.Store(true)
	if got := idOf(na.blockedBy("cdn.wild.example.", netip.Addr{})); got != idDownloaded {
		t.Errorf("allow off: got %q", got)
	}
	na.reg().allow.disabled.Store(false)

	// Pausing a named list only affects its entries.
	social.pausedUntil.Store(time.Now().Add(time.Minute).UnixNano())
	if na.isBlocked("www.social.example.") || !na.isBlocked("mine.example.") || !na.isBlocked("ads.example.") {
		t.Error("pausing a list affected the wrong source")
	}
	// An expired pause no longer applies.
	social.pausedUntil.Store(time.Now().Add(-time.Second).UnixNano())
	if !na.isBlocked("www.social.example.") || !social.pauseEnd().IsZero() {
		t.Error("expired pause still applies")
	}
}

func TestUserListsReload(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	if na.isBlocked("mine.example.") {
		t.Fatal("blocked before the list has it")
	}
	if err := os.WriteFile(listPath(dir, na.reg().get(firstListID)), []byte("mine.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	na.ReloadIfChanged(dir)
	if !na.isBlocked("mine.example.") {
		t.Error("an edited named list was not picked up by ReloadIfChanged")
	}
}

func TestMigrateExtra(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, extraFile), []byte("old.example\n"), 0644)
	// A settings file from before named lists, with the old "block" id.
	os.WriteFile(filepath.Join(dir, settingsFile), []byte(`{"disabled":["block"],"paused":{"allow":"2100-01-01T00:00:00Z"}}`), 0644)

	na := newTestNoAds(t, dir)
	first := na.reg().get(firstListID)
	if first == nil || first.Name() != firstListName {
		t.Fatalf("no %q list after migration: %+v", firstListName, na.reg().named())
	}
	if !first.disabled.Load() || na.reg().allow.pauseEnd().IsZero() {
		data, _ := os.ReadFile(filepath.Join(dir, settingsFile))
		t.Errorf("on/off and pause state were not carried over: disabled=%v pause=%v\n%s", first.disabled.Load(), na.reg().allow.pauseEnd(), data)
	}
	first.disabled.Store(false)
	if !na.isBlocked("old.example.") {
		t.Error("extra.domains was not copied into the first list")
	}

	// The migration runs once: the saved settings now have lists, and an
	// edited first list is not overwritten again from extra.domains.
	os.WriteFile(listPath(dir, first), []byte("new.example\n"), 0644)
	na = newTestNoAds(t, dir)
	if na.isBlocked("old.example.") || len(na.reg().named()) != 1 {
		t.Error("migration ran twice")
	}
}

func TestListLifecycle(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)

	s, err := na.createList(dir, "  Social Media  ")
	if err != nil {
		t.Fatal(err)
	}
	if s.id != "social-media" || s.Name() != "Social Media" {
		t.Errorf("created %q %q", s.id, s.Name())
	}
	if _, err := os.Stat(listPath(dir, s)); err != nil {
		t.Errorf("list file missing: %v", err)
	}
	for _, bad := range []string{"", "social media", "Blocked Domains", "x\ty", string(make([]rune, 61))} {
		if _, err := na.createList(dir, bad); err == nil {
			t.Errorf("createList(%q): expected an error", bad)
		}
	}
	// Names that slug to a taken id get a number.
	if s2, err := na.createList(dir, "Social-Media!"); err != nil || s2.id != "social-media-2" {
		t.Errorf("second list: %v %v", idOf(s2), err)
	}
	if s3, err := na.createList(dir, "Allow"); err != nil || s3.id != "allow-2" {
		t.Errorf("reserved id: %v %v", idOf(s3), err)
	}

	newName := "Social"
	if _, err := na.updateSource(dir, s.id, &newName, nil); err != nil || s.Name() != "Social" {
		t.Errorf("rename: %v", err)
	}
	takenName := "Blocked domains"
	if _, err := na.updateSource(dir, s.id, &takenName, nil); err == nil {
		t.Error("renaming to a taken name should fail")
	}

	// Everything survives a restart.
	fresh := newTestNoAds(t, dir)
	var names []string
	for _, l := range fresh.src.named() {
		names = append(names, l.Name())
	}
	if len(names) != 4 || names[0] != firstListName || names[1] != "Social" {
		t.Errorf("after restart: %v", names)
	}

	if err := na.deleteList(dir, s); err != nil {
		t.Fatal(err)
	}
	if na.reg().get(s.id) != nil {
		t.Error("deleted list still registered")
	}
	if _, err := os.Stat(listPath(dir, s)); !os.IsNotExist(err) {
		t.Error("deleted list's file still exists")
	}
}

func TestLoadSettingsBadFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, settingsFile), []byte("not json"), 0644)
	na := newTestNoAds(t, dir)
	for _, s := range na.reg().all() {
		if !s.active() {
			t.Errorf("source %s off after a bad %s", s.id, settingsFile)
		}
	}
}

func TestSettingsKeepPauses(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	na.reg().allow.pausedUntil.Store(time.Now().Add(time.Hour).UnixNano())
	na.reg().downloaded.disabled.Store(true)
	if err := na.saveSettings(dir); err != nil {
		t.Fatal(err)
	}

	fresh := newTestNoAds(t, dir)
	if fresh.src.allow.pauseEnd().IsZero() || fresh.src.allow.active() {
		t.Error("the allowlist pause was not restored")
	}
	if fresh.src.downloaded.active() || !fresh.src.get(firstListID).active() {
		t.Error("on/off state was not restored")
	}

	// A pause that ended while CoreDNS was down is dropped.
	os.WriteFile(filepath.Join(dir, settingsFile), []byte(`{"lists":[{"id":"blocked","name":"Blocked domains"}],"paused":{"blocked":"2000-01-01T00:00:00Z"}}`), 0644)
	fresh = newTestNoAds(t, dir)
	if b := fresh.src.get(firstListID); !b.active() || b.pausedUntil.Load() != 0 {
		t.Error("an expired pause was restored")
	}
}

func writeList(t *testing.T, dir string, s *source, content string) {
	t.Helper()
	if err := os.WriteFile(listPath(dir, s), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

// A bad baddomains.bin must not keep the user's lists and allowlist from
// loading, and must not count as a successful load.
func TestFromDirBadBinLoadsUserLists(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "baddomains.bin"), []byte("not a trie"), 0644)
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("*.wild.example\n"), 0644)
	os.WriteFile(filepath.Join(dir, extraFile), []byte("mine.example\n"), 0644) // migrated into "blocked"
	os.WriteFile(filepath.Join(dir, allowFile), []byte("cdn.wild.example\n"), 0644)
	reloadTimestamp.Set(42)
	t.Cleanup(func() { reloadTimestamp.Set(0) })

	na := newTestNoAds(t, dir)

	if got := idOf(na.blockedBy("mine.example.", netip.Addr{})); got != firstListID {
		t.Errorf("mine.example. blocked by %q, want %q", got, firstListID)
	}
	if got := idOf(na.blockedBy("cdn.wild.example.", netip.Addr{})); got != "" {
		t.Errorf("cdn.wild.example. blocked by %q, want allowed", got)
	}
	if got := idOf(na.blockedBy("x.wild.example.", netip.Addr{})); got != idDownloaded {
		t.Errorf("x.wild.example. blocked by %q, want %q (text fallback)", got, idDownloaded)
	}
	if got := testutil.ToFloat64(reloadTimestamp); got != 42 {
		t.Errorf("last_update_time_seconds = %v after a failed load, want it unchanged (42)", got)
	}
}

func TestEnsureREADME(t *testing.T) {
	dir := t.TempDir()
	na := &NoAds{}
	na.loadSettings(dir)

	readmePath := filepath.Join(dir, readmeFile)
	data, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("README.md not created: %v", err)
	}

	content := string(data)
	required := []string{
		// The names the code uses, so the README cannot drift from them.
		"baddomains.bin",
		listsDir + "/",
		allowFile,
		settingsFile,
		rebuildFile,
		"password",
		blocklistsFile,
		statusFile,
		"querylog/",
		segmentExt,
	}
	for _, req := range required {
		if !strings.Contains(content, req) {
			t.Errorf("README.md missing mention of %q", req)
		}
	}

	// Existing README must not be overwritten.
	custom := "# Custom README\n"
	if err := os.WriteFile(readmePath, []byte(custom), 0644); err != nil {
		t.Fatal(err)
	}
	ensureREADME(dir)
	after, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != custom {
		t.Errorf("ensureREADME overwrote existing file: got %q, want %q", string(after), custom)
	}
}

// Server blocks with the same directory share their sources: what the web
// UI of one changes applies to the others, and loading settings again (a
// second block starting, or a Corefile reload) keeps the loaded lists.
func TestSourcesSharedAcrossInstances(t *testing.T) {
	dir := t.TempDir()
	newInstance := func() *NoAds {
		na := &NoAds{src: sharedSources(dir)}
		na.loadSettings(dir)
		na.FromDir(dir)
		return na
	}
	a := newInstance()
	u := newWebUI(a, dir)
	h := u.handler()
	w := do(h, http.MethodPost, "/api/sources", `{"name":"Social"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	os.WriteFile(filepath.Join(dir, listsDir, "social.domains"), []byte("social.example\n"), 0644)
	a.ReloadIfChanged(dir)
	b := newInstance()
	if !b.isBlocked("social.example.") {
		t.Fatal("the second instance does not block the new list")
	}
	if !a.isBlocked("social.example.") {
		t.Fatal("loading settings again dropped the loaded list")
	}

	if w := do(h, http.MethodPost, "/api/pause", `{"minutes":5}`); w.Code != http.StatusOK {
		t.Fatalf("pause: %d %s", w.Code, w.Body)
	}
	if b.isBlocked("social.example.") {
		t.Error("a pause from the first instance's UI does not reach the second")
	}

	if sharedSources(dir+string(filepath.Separator)) != sharedSources(dir) {
		t.Error("sharedSources did not normalize directory path")
	}
	if other := sharedSources(t.TempDir()); other == a.reg() {
		t.Error("different directories share sources")
	}
}

func TestTempAllow(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	writeList(t, dir, na.reg().get(firstListID), "tracker.example\n")
	if !na.loadUserLists(dir) {
		t.Fatal("loadUserLists failed")
	}
	if !na.isBlocked("tracker.example.") {
		t.Fatal("tracker.example. should be blocked")
	}

	// 1. Temporarily allow for 10 minutes.
	if err := na.setTempAllow(dir, "tracker.example", time.Now().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if na.isBlocked("tracker.example.") {
		t.Error("tracker.example. is blocked despite temporary allow")
	}
	if na.isBlocked("sub.tracker.example.") {
		t.Error("sub.tracker.example. is blocked despite parent temporary allow")
	}

	// 2. Settings saved and restored.
	fresh := newTestNoAds(t, dir)
	if !fresh.loadUserLists(dir) {
		t.Fatal("loadUserLists failed on fresh")
	}
	if fresh.isBlocked("tracker.example.") {
		t.Error("tracker.example. is blocked on restored instance")
	}

	// 3. Remove temp allow.
	if err := na.setTempAllow(dir, "tracker.example", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if !na.isBlocked("tracker.example.") {
		t.Error("tracker.example. is not blocked after removing temporary allow")
	}
}

func TestSourcesConcurrentMutationsAndReloads(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, allowFile), []byte("ok.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	na := newTestNoAds(t, dir)

	const iters = 15
	var wg sync.WaitGroup
	wg.Add(5)

	go func() {
		defer wg.Done()
		for i := range iters {
			s, err := na.createList(dir, "Temp")
			if err != nil {
				t.Errorf("createList(%d): %v", i, err)
				continue
			}
			renamed := fmt.Sprintf("Temp %d", i)
			enabled := i%2 == 0
			if _, err := na.updateSource(dir, s.id, &renamed, &enabled); err != nil && !errors.Is(err, errUnknownSource) {
				t.Errorf("updateSource(%d): %v", i, err)
			}
			if err := na.setSchedule(dir, s, nil); err != nil && !errors.Is(err, errUnknownSource) {
				t.Errorf("setSchedule(%d): %v", i, err)
			}
			if err := na.setClients(dir, s, nil); err != nil && !errors.Is(err, errUnknownSource) {
				t.Errorf("setClients(%d): %v", i, err)
			}
			if err := na.deleteList(dir, s); err != nil && !errors.Is(err, errUnknownSource) {
				t.Errorf("deleteList(%d): %v", i, err)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for i := range iters {
			until := time.Time{}
			if i%2 == 0 {
				until = time.Now().Add(time.Minute)
			}
			if err := na.setTempAllow(dir, "tracker.example", until); err != nil {
				t.Errorf("setTempAllow(%d): %v", i, err)
			}
			na.updateSchedules(time.Now())
		}
	}()

	go func() {
		defer wg.Done()
		for i := range iters {
			allow := "ok.example\n"
			if i%2 == 1 {
				allow = "ok.example\nextra.example\n"
			}
			err := na.restoreBackup(dir, func() error {
				if err := writeFileAtomic(filepath.Join(dir, allowFile), []byte(allow)); err != nil {
					return err
				}
				return writeFileAtomic(filepath.Join(dir, settingsFile), []byte(`{"lists":[{"id":"blocked","name":"Blocked domains"}]}`))
			})
			if err != nil {
				t.Errorf("restoreBackup(%d): %v", i, err)
			}
		}
	}()

	go func() {
		defer wg.Done()
		for range iters {
			na.ReloadIfChanged(dir)
		}
	}()

	go func() {
		defer wg.Done()
		for range iters * 4 {
			_ = na.isBlocked("tracker.example.")
			_ = na.isBlocked("ok.example.")
		}
	}()

	wg.Wait()
}

// A sources.json that cannot be parsed is moved aside, never written over:
// at startup the defaults are used, and on a reload the loaded lists stay.
func TestLoadSettingsBrokenFile(t *testing.T) {
	const broken = `{"lists":[{"id":"blocked","name":"Blocked"},{"id":"social","name":"Social"}],`
	for _, tc := range []struct {
		name      string
		loaded    bool // lists were loaded before the file broke
		wantLists []string
	}{
		{"startup", false, []string{firstListID}},
		{"reload", true, []string{firstListID, "social"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, settingsFile)
			na := &NoAds{}
			if tc.loaded {
				na.loadSettings(dir)
				u := newWebUI(na, dir)
				if w := do(u.handler(), http.MethodPost, "/api/sources", `{"name":"Social"}`); w.Code != http.StatusOK {
					t.Fatalf("create: %d %s", w.Code, w.Body)
				}
			}
			if err := os.WriteFile(p, []byte(broken), 0644); err != nil {
				t.Fatal(err)
			}
			na.loadSettings(dir)

			if got, _ := os.ReadFile(p + ".bad"); string(got) != broken {
				t.Errorf("%s.bad = %q, want the broken file", settingsFile, got)
			}
			ids := func(na *NoAds) (out []string) {
				for _, s := range na.reg().named() {
					out = append(out, s.id)
				}
				return out
			}
			if got := ids(na); !slices.Equal(got, tc.wantLists) {
				t.Errorf("lists = %v, want %v", got, tc.wantLists)
			}
			// What was written back loads the same lists.
			fresh := &NoAds{}
			fresh.loadSettings(dir)
			if got := ids(fresh); !slices.Equal(got, tc.wantLists) {
				t.Errorf("lists after a fresh load = %v, want %v", got, tc.wantLists)
			}
		})
	}
}
