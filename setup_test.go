package noads

import (
	"testing"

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
		{true, `noads {
			reload
		}`},
		{true, `noads {
			reload 5
		}`},
		{true, `noads {
			unknown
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
