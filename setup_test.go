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
