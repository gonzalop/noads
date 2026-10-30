package noads

import (
	"strings"

	"github.com/coredns/caddy"
	_ "github.com/coredns/coredns/coremain"
)

// Version is the noads version, set at build time via -ldflags "-X github.com/gonzalop/noads.Version=...".
var Version = "dev"

func init() {
	if Version != "" && !strings.Contains(caddy.AppVersion, "-with-noads-") {
		caddy.AppVersion += "-with-noads-" + Version
	}
}
