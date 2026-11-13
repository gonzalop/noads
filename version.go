package noads

import (
	"strings"

	"github.com/coredns/caddy"
	// Sets caddy.AppVersion before our init appends the noads suffix.
	_ "github.com/coredns/coredns/coremain"
)

// Version is the noads version, set at build time via -ldflags "-X github.com/gonzalop/noads.Version=...".
var Version = "dev"

func init() {
	if Version != "" && !strings.Contains(caddy.AppVersion, "-with-noads-") {
		caddy.AppVersion += "-with-noads-" + Version
	}
}
