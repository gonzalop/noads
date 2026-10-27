package noads

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
)

const defaultDir = "/var/lib/coredns/noads"

func init() { plugin.Register("noads", setup) }

func setup(c *caddy.Controller) error {
	c.Next() // skip plugin name
	na, dir, reload, err := parseNoAds(c)
	if err != nil {
		return err
	}

	c.OnStartup(func() error {
		registerMetrics(c)
		return na.FromDir(dir)
	})

	if reload > 0 {
		quit := make(chan struct{})
		c.OnStartup(func() error {
			go func() {
				tick := time.NewTicker(reload)
				defer tick.Stop()
				for {
					select {
					case <-tick.C:
						if err := na.ReloadIfChanged(dir); err != nil {
							log.Warningf("Failed to reload blocklist: %v", err)
						}
					case <-quit:
						return
					}
				}
			}()
			return nil
		})
		c.OnShutdown(func() error {
			close(quit)
			return nil
		})
	}

	dnsserver.GetConfig(c).AddPlugin(na.AddPlugin)
	return nil
}

// parseNoAds parses the noads plug in configuration.
// noads [/absolute/path/to/load] [log]
// noads [log] [/absolute/path/to/load]
func parseNoAds(c *caddy.Controller) (*NoAds, string, time.Duration, error) {
	na := &NoAds{}
	dir := defaultDir
	dirset := false
	vset := false
	var reload time.Duration

	for c.NextArg() {
		v := c.Val()
		if v == "{" {
			break
		}
		if v == "log" && !vset {
			vset = true
			na.verbose = true
			continue
		}
		if !dirset {
			dirset = true
			dir = filepath.Clean(v)
			if !filepath.IsAbs(dir) {
				return nil, "", 0, fmt.Errorf("must be an absolute path: %q", dir)
			}
			continue
		}
		return nil, "", 0, fmt.Errorf("invalid argument: %q", v)
	}

	parseBody := func() error {
		switch c.Val() {
		case "reload":
			if !c.NextArg() {
				return c.ArgErr()
			}
			t, err := time.ParseDuration(c.Val())
			if err != nil {
				return err
			}
			reload = t
		default:
			return c.Errf("unknown property '%s'", c.Val())
		}
		return nil
	}

	// If the argument loop was broken because we found a "{" (start of block),
	// we need to handle the block manually because NextArg consumed the "{".
	if c.Val() == "{" {
		for c.Next() {
			if c.Val() == "}" {
				break
			}
			if err := parseBody(); err != nil {
				return nil, "", 0, err
			}
		}
		return na, dir, reload, nil
	}

	for c.NextBlock() {
		if err := parseBody(); err != nil {
			return nil, "", 0, err
		}
	}

	return na, dir, reload, nil
}
