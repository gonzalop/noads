package noads

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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
		if got := na.src.get(id).entries.Load(); got != want {
			t.Errorf("%s entries = %d, want %d", id, got, want)
		}
	}

	// Allowlist off: its exemptions stop applying.
	na.src.allow.disabled.Store(true)
	if got := idOf(na.blockedBy("cdn.wild.example.", netip.Addr{})); got != idDownloaded {
		t.Errorf("allow off: got %q", got)
	}
	na.src.allow.disabled.Store(false)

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
	if err := os.WriteFile(listPath(dir, na.src.get(firstListID)), []byte("mine.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := na.ReloadIfChanged(dir); err != nil {
		t.Fatal(err)
	}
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
	first := na.src.get(firstListID)
	if first == nil || first.Name() != firstListName {
		t.Fatalf("no %q list after migration: %+v", firstListName, na.src.named())
	}
	if !first.disabled.Load() || na.src.allow.pauseEnd().IsZero() {
		data, _ := os.ReadFile(filepath.Join(dir, settingsFile))
		t.Errorf("on/off and pause state were not carried over: disabled=%v pause=%v\n%s", first.disabled.Load(), na.src.allow.pauseEnd(), data)
	}
	first.disabled.Store(false)
	if !na.isBlocked("old.example.") {
		t.Error("extra.domains was not copied into the first list")
	}

	// The migration runs once: the saved settings now have lists, and an
	// edited first list is not overwritten again from extra.domains.
	os.WriteFile(listPath(dir, first), []byte("new.example\n"), 0644)
	na = newTestNoAds(t, dir)
	if na.isBlocked("old.example.") || len(na.src.named()) != 1 {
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

	if err := na.renameList(dir, s, "Social"); err != nil || s.Name() != "Social" {
		t.Errorf("rename: %v", err)
	}
	if err := na.renameList(dir, s, "Blocked domains"); err == nil {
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
	if na.src.get(s.id) != nil {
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
	for _, s := range na.src.all() {
		if !s.active() {
			t.Errorf("source %s off after a bad %s", s.id, settingsFile)
		}
	}
}

func TestSettingsKeepPauses(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	na.src.allow.pausedUntil.Store(time.Now().Add(time.Hour).UnixNano())
	na.src.downloaded.disabled.Store(true)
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
		"baddomains.bin",
		"lists/",
		"allow.domains",
		"sources.json",
		"rebuild.request",
		"password",
		"blocklists.json",
		"builder.status",
		"querylog/",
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
