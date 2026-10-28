package noads

import (
	"fmt"
	"net"
	"path/filepath"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
)

const (
	defaultDir    = "/var/lib/coredns/noads"
	defaultUIAddr = "127.0.0.1:8053"
)

func init() { plugin.Register("noads", setup) }

func setup(c *caddy.Controller) error {
	c.Next() // skip plugin name
	na, dir, reload, err := parseNoAds(c)
	if err != nil {
		return err
	}

	c.OnStartup(func() error {
		registerMetrics(c)
		buildDir.Store(&dir)
		na.loadSettings(dir)
		return na.FromDir(dir)
	})

	// Turn scheduled sources on and off at the start of every minute.
	schedQuit := make(chan struct{})
	c.OnStartup(func() error {
		go na.runSchedules(schedQuit)
		return nil
	})
	c.OnShutdown(func() error {
		close(schedQuit)
		return nil
	})

	if reload > 0 {
		quit := make(chan struct{})
		na.reloadEvery = reload
		c.OnStartup(func() error {
			na.lastCheck.Store(time.Now().UnixNano())
			go func() {
				tick := time.NewTicker(reload)
				defer tick.Stop()
				for {
					select {
					case t := <-tick.C:
						na.lastCheck.Store(t.UnixNano())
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

	if na.uiAddr != "" {
		na.recent = newRecentLog(recentSize)
		u := newWebUI(na, dir)
		// Same lifecycle as CoreDNS's health plugin: on a Corefile reload the
		// old instance stops before the new one starts on the same address.
		c.OnStartup(u.start)
		c.OnRestart(u.stop)
		c.OnFinalShutdown(u.stop)
		c.OnRestartFailed(u.start)
	}

	dnsserver.GetConfig(c).AddPlugin(na.AddPlugin)
	return nil
}

// parseNoAds parses the noads plug in configuration.
// noads [/absolute/path/to/load] [log]
// noads [log] [/absolute/path/to/load]
//
// Block properties: reload <duration>, ui [address].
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
		case "ui":
			addr := defaultUIAddr
			if c.NextArg() {
				addr = c.Val()
			}
			if c.NextArg() {
				return c.ArgErr()
			}
			if _, _, err := net.SplitHostPort(addr); err != nil {
				return c.Errf("invalid ui address %q: %v", addr, err)
			}
			na.uiAddr = addr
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
