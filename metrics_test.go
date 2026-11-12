package noads

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestBuildCollector(t *testing.T) {
	dir := t.TempDir()
	acquireBuildDir(dir)
	t.Cleanup(func() { releaseBuildDir(dir) })

	// No file: no metrics, and no error.
	if n := testutil.CollectAndCount(buildCollector{}); n != 0 {
		t.Fatalf("got %d metrics without last-build.json, want 0", n)
	}

	status := `{
  "finished": "2026-10-28T10:00:00Z",
  "ok": true,
  "lists": [
    {"url": "https://a.example/hosts", "name": "A", "entries": 10, "status": "ok", "changed": "2026-10-27T10:00:00Z"},
    {"url": "https://b.example/hosts", "entries": 5, "status": "stale"},
    {"url": "https://b.example/hosts", "entries": 5, "status": "stale"}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, statusFile), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	want := `
# HELP coredns_noads_build_finished_time_seconds Unix time the last blocklist build finished.
# TYPE coredns_noads_build_finished_time_seconds gauge
coredns_noads_build_finished_time_seconds 1.7931816e+09
# HELP coredns_noads_build_success 1 if the last blocklist build succeeded, else 0.
# TYPE coredns_noads_build_success gauge
coredns_noads_build_success 1
# HELP coredns_noads_list_changed_time_seconds Unix time a downloaded list's content last changed.
# TYPE coredns_noads_list_changed_time_seconds gauge
coredns_noads_list_changed_time_seconds{name="A",url="https://a.example/hosts"} 1.7930952e+09
# HELP coredns_noads_list_entries Domains taken from a downloaded list in the last build.
# TYPE coredns_noads_list_entries gauge
coredns_noads_list_entries{name="A",url="https://a.example/hosts"} 10
coredns_noads_list_entries{name="",url="https://b.example/hosts"} 5
# HELP coredns_noads_list_up 1 if the last build downloaded a list or found its cache current, 0 if it failed (stale cache or error).
# TYPE coredns_noads_list_up gauge
coredns_noads_list_up{name="A",url="https://a.example/hosts"} 1
coredns_noads_list_up{name="",url="https://b.example/hosts"} 0
`
	if err := testutil.CollectAndCompare(buildCollector{}, strings.NewReader(want)); err != nil {
		t.Error(err)
	}
}

func TestBuildDirRefcounting(t *testing.T) {
	dirA := filepath.Join(t.TempDir(), "a")
	dirB := filepath.Join(t.TempDir(), "b")

	acquireBuildDir(dirA + "/")
	acquireBuildDir(dirA)
	acquireBuildDir(dirB)
	t.Cleanup(func() {
		releaseBuildDir(dirA)
		releaseBuildDir(dirA)
		releaseBuildDir(dirB)
	})

	if got := currentBuildDir(); got != dirA {
		t.Fatalf("currentBuildDir = %q, want %q", got, dirA)
	}
	releaseBuildDir(dirA + "/")
	if got := currentBuildDir(); got != dirA {
		t.Fatalf("after one release: currentBuildDir = %q, want %q", got, dirA)
	}
	releaseBuildDir(dirA)
	if got := currentBuildDir(); got != dirB {
		t.Fatalf("after releasing dirA: currentBuildDir = %q, want %q", got, dirB)
	}
	releaseBuildDir(dirB)
	if got := currentBuildDir(); got != "" {
		t.Fatalf("after releasing all: currentBuildDir = %q, want empty", got)
	}
}
