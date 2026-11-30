package noads

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"unsafe"

	"github.com/coredns/caddy"
)

func TestSetup(t *testing.T) {
	tests := []struct {
		shouldErr bool
		input     string
	}{
		{false, "noads"},
		{false, "noads log"},
		{false, "noads /directory/may/not/exist"},
		{false, "noads /directory/may/not/exist log"},
		{false, "noads log /directory/may/not/exist"},
		{false, "noads log /../../someplace"},

		{true, "noads log ../../someplace"},
		{true, "noads ../../someplace"},
		{true, "noads log /directory/may/not/exist log"},
		{true, "noads log log"},
		{true, "noads onewordnotok"},
		{true, "noads notanabsolutedirectory log"},
		{true, "noads twowords notok"},
		{false, "noads { }"},
		{false, `noads {
			reload 30s
		}`},
		{false, `noads {
			ttl 15
		}`},
		{false, `noads {
			ttl 30s
		}`},
		{false, `noads {
			ttl 0
		}`},
		{true, `noads {
			ttl
		}`},
		{true, `noads {
			ttl -5
		}`},
		{true, `noads {
			ttl -5s
		}`},
		{true, `noads {
			ttl invalid
		}`},
		{true, `noads {
			ttl 10 20
		}`},
		{true, `noads {
			reload
		}`},
		{true, `noads {
			reload 5
		}`},
		{true, `noads {
			unknown
		}`},
		{false, `noads {
			querylog
		}`},
		{false, `noads {
			querylog 7d
		}`},
		{false, `noads {
			querylog 36h
		}`},
		{true, `noads {
			querylog 10m
		}`},
		{true, `noads {
			querylog 7d 8d
		}`},
		{false, `noads {
			hosts_file /var/lib/coredns/dhcp/hosts
		}`},
		{false, `noads {
			hostsfile /etc/hosts
		}`},
		{true, `noads {
			hosts_file
		}`},
		{true, `noads {
			hosts_file relative/hosts
		}`},
		{true, `noads {
			hosts_file /etc/hosts /etc/extra
		}`},
	}

	for _, tt := range tests {
		c := caddy.NewTestController("dns", tt.input)
		if err := setup(c); tt.shouldErr && err == nil {
			t.Errorf("Test %q: Expected error but found nil", tt.input)
		} else if !tt.shouldErr && err != nil {
			t.Errorf("Test %q: Expected no error but found error: %v", tt.input, err)
		}
	}
}

// A Corefile reload that fails after the new instances started must stop
// them, and only them.
func TestFailedReloadStopsNewInstances(t *testing.T) {
	var s startedSet
	stopped := map[string]bool{}
	stopper := func(name string) func() { return func() { stopped[name] = true } }

	s.add(stopper("old")) // first start
	s.reset()             // reload: old instances' OnRestart
	s.add(stopper("new1"))
	s.add(stopper("new2"))
	s.stopAll() // reload failed: old instances' OnRestartFailed
	s.stopAll() // each old noads block runs it; the second finds nothing

	if stopped["old"] || !stopped["new1"] || !stopped["new2"] {
		t.Errorf("stopped = %v, want new1 and new2 only", stopped)
	}
}

func TestSetupTTL(t *testing.T) {
	tests := []struct {
		input   string
		wantTTL uint32
	}{
		{"noads", defaultTTL},
		{"noads {\n ttl 15\n}", 15},
		{"noads {\n ttl 2m\n}", 120},
		{"noads {\n ttl 0\n}", 0},
	}
	for _, tt := range tests {
		c := caddy.NewTestController("dns", tt.input)
		c.Next()
		na, _, _, err := parseNoAds(c)
		if err != nil {
			t.Errorf("%q: unexpected error: %v", tt.input, err)
			continue
		}
		if na.ttl != tt.wantTTL {
			t.Errorf("%q: na.ttl = %d, want %d", tt.input, na.ttl, tt.wantTTL)
		}
	}
}

func caddyInstance(c *caddy.Controller) *caddy.Instance {
	field := reflect.ValueOf(c).Elem().FieldByName("instance")
	return reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Interface().(*caddy.Instance)
}

func TestSetupLifecycle(t *testing.T) {
	dir := t.TempDir()
	input := fmt.Sprintf("noads %s {\n reload 100ms\n querylog 24h\n ui 127.0.0.1:0\n}", dir)

	// Instance 1: initial startup
	c1 := caddy.NewTestController("dns", input)
	if err := setup(c1); err != nil {
		t.Fatalf("setup c1 failed: %v", err)
	}
	inst1 := caddyInstance(c1)
	for _, fn := range inst1.OnStartup {
		if err := fn(); err != nil {
			t.Fatalf("inst1 OnStartup failed: %v", err)
		}
	}

	ql := sharedQueryLog(filepath.Join(dir, "querylog"))
	ql.life.Lock()
	if ql.refs != 1 {
		t.Errorf("querylog refs = %d, want 1", ql.refs)
	}
	ql.life.Unlock()

	// Reload begins: inst1 runs OnRestart (stops UI, resets reloading)
	for _, fn := range inst1.OnRestart {
		if err := fn(); err != nil {
			t.Fatalf("inst1 OnRestart failed: %v", err)
		}
	}

	// Instance 2: starts up during reload
	c2 := caddy.NewTestController("dns", input)
	if err := setup(c2); err != nil {
		t.Fatalf("setup c2 failed: %v", err)
	}
	inst2 := caddyInstance(c2)
	for _, fn := range inst2.OnStartup {
		if err := fn(); err != nil {
			t.Fatalf("inst2 OnStartup failed: %v", err)
		}
	}

	ql.life.Lock()
	if ql.refs != 2 {
		t.Errorf("querylog refs during reload = %d, want 2", ql.refs)
	}
	ql.life.Unlock()

	// Reload fails: inst1 runs OnRestartFailed (stops inst2, restarts inst1 UI)
	for _, fn := range inst1.OnRestartFailed {
		if err := fn(); err != nil {
			t.Fatalf("inst1 OnRestartFailed failed: %v", err)
		}
	}

	ql.life.Lock()
	if ql.refs != 1 {
		t.Errorf("querylog refs after reload failed = %d, want 1", ql.refs)
	}
	ql.life.Unlock()

	// Shutdown inst1 cleanly
	for _, fn := range inst1.OnShutdown {
		if err := fn(); err != nil {
			t.Fatalf("inst1 OnShutdown failed: %v", err)
		}
	}
	for _, fn := range inst1.OnFinalShutdown {
		if err := fn(); err != nil {
			t.Fatalf("inst1 OnFinalShutdown failed: %v", err)
		}
	}

	ql.life.Lock()
	if ql.refs != 0 {
		t.Errorf("querylog refs after shutdown = %d, want 0", ql.refs)
	}
	ql.life.Unlock()
}

func TestSetupPreservesCorefileDirectives(t *testing.T) {
	dir := t.TempDir()
	corefile := fmt.Sprintf("noads %s {\n reload 0\n safesearch\n rebind_protect off\n block_mode nxdomain\n}\n", dir)
	c := caddy.NewTestController("dns", corefile)
	if err := setup(c); err != nil {
		t.Fatalf("setup: %v", err)
	}
	inst := caddyInstance(c)
	for _, fn := range inst.OnStartup {
		if err := fn(); err != nil {
			t.Fatalf("OnStartup: %v", err)
		}
	}
	t.Cleanup(func() {
		for _, fn := range inst.OnShutdown {
			_ = fn()
		}
	})
	src := sharedSources(dir)
	if !src.safeSearch.Load() {
		t.Error("safesearch = false, want true")
	}
	if src.rebindProtect.Load() {
		t.Error("rebindProtect = true, want false")
	}
	if bm := src.blockMode.Load(); bm == nil || *bm != "nxdomain" {
		t.Errorf("blockMode = %v, want nxdomain", bm)
	}

	// Turning SafeSearch off in settings must stick across loadSettings even
	// when safesearch is enabled in the Corefile.
	src.safeSearch.Store(false)
	na := &NoAds{src: src, defSafeSearch: true}
	if err := na.saveSettings(dir); err != nil {
		t.Fatalf("saveSettings: %v", err)
	}
	na.loadSettings(dir)
	if src.safeSearch.Load() {
		t.Error("safesearch turned back on after loadSettings, want false")
	}
}
