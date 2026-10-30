package noads

import (
	"strings"
	"testing"

	"github.com/coredns/caddy"
)

func TestAppVersion(t *testing.T) {
	if !strings.Contains(caddy.AppVersion, "-with-noads-") {
		t.Fatalf("expected caddy.AppVersion to contain -with-noads-, got %q", caddy.AppVersion)
	}
	if !strings.HasSuffix(caddy.AppVersion, Version) {
		t.Fatalf("expected caddy.AppVersion to end with %q, got %q", Version, caddy.AppVersion)
	}
}
