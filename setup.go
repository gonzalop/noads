package noads

import (
	"fmt"
	"path"

	"github.com/caddyserver/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metrics"
)

const defaultDir = "/var/lib/coredns/noads"

func init() { plugin.Register("noads", setup) }

func setup(c *caddy.Controller) error {
	na, err := parseNoAds(c)
	if err != nil {
		return err
	}

	c.OnStartup(func() error {
		metrics.MustRegister(c, blockedRequests, refusedRequests, reloadTimestamp)
		return nil
	})

	c.OnStartup(na.OnStartup)
	c.OnShutdown(na.OnShutdown)
	dnsserver.GetConfig(c).AddPlugin(na.AddPlugin)
	return nil
}

func parseNoAds(c *caddy.Controller) (*NoAds, error) {
	// noads [/absolute/path/to/watch] [log]
	// noads [log] [/absolute/path/to/watch]
	na := &NoAds{dir: defaultDir}
	dirset := false
	vset := false
	for _ = c.NextArg(); c.NextArg(); {
		v := c.Val()
		if v == "log" && !vset {
			vset = true
			na.verbose = true
			continue
		}
		if !dirset {
			dirset = true
			na.dir = path.Clean(v)
			if !path.IsAbs(na.dir) {
				return nil, fmt.Errorf("must be an absolute path: %q", na.dir)
			}
			continue
		}
		return nil, fmt.Errorf("invalid argument: %q", v)
	}
	return na, nil
}
