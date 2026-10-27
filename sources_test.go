package noads

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBlockedBySources(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "lists.txt"), []byte("# comment\n*.wild.example\nads.example\n0.0.0.0 h1.example h2.example\n"), 0644)
	os.WriteFile(filepath.Join(dir, extraFile), []byte("mine.example\n"), 0644)
	os.WriteFile(filepath.Join(dir, allowFile), []byte("cdn.wild.example\n# comment\n*.ok.wild.example\n"), 0644)
	na := &NoAds{}
	na.FromDir(dir)

	tests := []struct {
		name string
		want source
	}{
		{"ads.example.", srcLists},
		{"x.wild.example.", srcLists},
		{"cdn.wild.example.", srcNone},
		{"img.cdn.wild.example.", srcLists},
		{"a.ok.wild.example.", srcNone},
		{"mine.example.", srcBlock},
		{"h2.example.", srcLists},
		{"other.example.", srcNone},
	}
	for _, tt := range tests {
		if got := na.blockedBy(tt.name); got != tt.want {
			t.Errorf("blockedBy(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}

	// Comments are skipped and hosts-file lines give one entry per domain.
	for src, want := range map[source]int64{srcLists: 4, srcBlock: 1, srcAllow: 2} {
		if got := na.src[src].entries.Load(); got != want {
			t.Errorf("%v entries = %d, want %d", src, got, want)
		}
	}

	// Allowlist off: its exemptions stop applying.
	na.src[srcAllow].disabled.Store(true)
	if got := na.blockedBy("cdn.wild.example."); got != srcLists {
		t.Errorf("allow off: got %v", got)
	}
	na.src[srcAllow].disabled.Store(false)

	// Pausing the user's blocked list only affects its entries.
	na.src[srcBlock].pausedUntil.Store(time.Now().Add(time.Minute).UnixNano())
	if na.isBlocked("mine.example.") || !na.isBlocked("ads.example.") {
		t.Error("pausing the blocked list affected the wrong source")
	}
	// An expired pause no longer applies.
	na.src[srcBlock].pausedUntil.Store(time.Now().Add(-time.Second).UnixNano())
	if !na.isBlocked("mine.example.") || !na.pauseEnd(srcBlock).IsZero() {
		t.Error("expired pause still applies")
	}
}

func TestUserListsReload(t *testing.T) {
	dir := t.TempDir()
	na := &NoAds{}
	na.FromDir(dir)
	if na.isBlocked("mine.example.") {
		t.Fatal("blocked before the list exists")
	}
	if err := os.WriteFile(filepath.Join(dir, extraFile), []byte("mine.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := na.ReloadIfChanged(dir); err != nil {
		t.Fatal(err)
	}
	if !na.isBlocked("mine.example.") {
		t.Error("a new extra.domains was not picked up by ReloadIfChanged")
	}
}

func TestLoadSettingsBadFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, settingsFile), []byte("not json"), 0644)
	na := &NoAds{}
	na.loadSettings(dir)
	for s := range numSources {
		if !na.active(s) {
			t.Errorf("source %v off after a bad %s", s, settingsFile)
		}
	}
}

func TestSettingsKeepPauses(t *testing.T) {
	dir := t.TempDir()
	na := &NoAds{}
	na.src[srcAllow].pausedUntil.Store(time.Now().Add(time.Hour).UnixNano())
	na.src[srcLists].disabled.Store(true)
	if err := na.saveSettings(dir); err != nil {
		t.Fatal(err)
	}

	fresh := &NoAds{}
	fresh.loadSettings(dir)
	if fresh.pauseEnd(srcAllow).IsZero() || fresh.active(srcAllow) {
		t.Error("the allowlist pause was not restored")
	}
	if fresh.active(srcLists) || !fresh.active(srcBlock) {
		t.Error("on/off state was not restored")
	}

	// A pause that ended while CoreDNS was down is dropped.
	os.WriteFile(filepath.Join(dir, settingsFile), []byte(`{"paused":{"block":"2000-01-01T00:00:00Z"}}`), 0644)
	fresh = &NoAds{}
	fresh.loadSettings(dir)
	if !fresh.active(srcBlock) || fresh.src[srcBlock].pausedUntil.Load() != 0 {
		t.Error("an expired pause was restored")
	}
}
