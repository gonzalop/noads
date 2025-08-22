package noads

import (
	"fmt"
	"path"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
)

const defaultDir = "/var/lib/coredns/noads"

func init() { plugin.Register("noads", setup) }

func setup(c *caddy.Controller) error {
	c.Next() // skip plugin name
	na, dir, err := parseNoAds(c)
	if err != nil {
		return err
	}

	if c.NextBlock() {
		return c.Err("unexpected block")
	}

	c.OnStartup(func() error {
		registerMetrics(c)
		return na.FromDir(dir)
	})
	dnsserver.GetConfig(c).AddPlugin(na.AddPlugin)
	return nil
}

// parseNoAds parses the noads plug in configuration.
// noads [/absolute/path/to/load] [log]
// noads [log] [/absolute/path/to/load]
func parseNoAds(c *caddy.Controller) (*NoAds, string, error) {
	na := &NoAds{}
	dir := defaultDir
	dirset := false
	vset := false
	for c.NextArg() {
		v := c.Val()
		if v == "log" && !vset {
			vset = true
			na.verbose = true
			continue
		}
		if !dirset {
			dirset = true
			dir = path.Clean(v)
			if !path.IsAbs(dir) {
				return nil, "", fmt.Errorf("must be an absolute path: %q", dir)
			}
			continue
		}
		return nil, "", fmt.Errorf("invalid argument: %q", v)
	}
	return na, dir, nil
}
