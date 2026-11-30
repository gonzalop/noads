package noads

import (
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	na.src = sharedSources(dir)

	// stop ends everything this instance starts: its goroutines and UI.
	var stops []func()
	stop := sync.OnceFunc(func() {
		for _, f := range stops {
			f()
		}
	})

	var buildAcquired atomic.Bool
	c.OnStartup(func() error {
		registerMetrics()
		acquireBuildDir(dir)
		buildAcquired.Store(true)
		reloading.add(stop)
		na.loadSettings(dir)
		na.FromDir(dir)
		return nil
	})
	stops = append(stops, func() {
		if buildAcquired.Load() {
			releaseBuildDir(dir)
		}
	})
	c.OnRestart(func() error {
		reloading.reset()
		return nil
	})
	// Runs before the UI's OnRestartFailed below, so the failed instance's
	// UI is gone before this one listens again.
	c.OnRestartFailed(func() error {
		reloading.stopAll()
		return nil
	})
	c.OnShutdown(func() error {
		stop()
		return nil
	})

	// Turn scheduled sources on and off at the start of every minute.
	schedQuit := make(chan struct{})
	stops = append(stops, func() { close(schedQuit) })
	c.OnStartup(func() error {
		go na.runSchedules(schedQuit)
		return nil
	})

	if reload > 0 {
		quit := make(chan struct{})
		stops = append(stops, func() { close(quit) })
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
						na.ReloadIfChanged(dir)
					case <-quit:
						return
					}
				}
			}()
			return nil
		})
	}

	if keep := na.qlogKeep; keep > 0 {
		l := sharedQueryLog(filepath.Join(dir, "querylog"))
		na.qlog = l
		var acquired atomic.Bool
		c.OnStartup(func() error {
			l.acquire(keep)
			acquired.Store(true)
			return nil
		})
		stops = append(stops, func() {
			if acquired.Load() {
				l.release()
			}
		})
	}

	if na.uiAddr != "" {
		na.recent = newRecentLog(recentSize)
		u := newWebUI(na, dir)
		// Same lifecycle as CoreDNS's health plugin: on a Corefile reload the
		// old instance stops before the new one starts on the same address.
		stops = append(stops, func() { u.stop() })
		c.OnStartup(u.start)
		c.OnRestart(u.stop)
		c.OnFinalShutdown(u.stop)
		c.OnRestartFailed(u.start)
	}

	dnsserver.GetConfig(c).AddPlugin(na.addPlugin)
	return nil
}

// reloading tracks the instances started by the Corefile load in progress.
// If a reload fails after some of them started, Caddy runs OnRestartFailed
// only on the old instances and never stops the new ones, which would keep
// their goroutines, lists and UI (sharing the old UI's port) alive. The
// old instances stop them with stopAll.
var reloading startedSet

type startedSet struct {
	mu    sync.Mutex
	stops []func()
}

func (s *startedSet) add(stop func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stops = append(s.stops, stop)
}

// reset starts a new load: the instances started so far are the ones
// serving now.
func (s *startedSet) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stops = nil
}

func (s *startedSet) stopAll() {
	s.mu.Lock()
	stops := s.stops
	s.stops = nil
	s.mu.Unlock()
	for _, stop := range stops {
		stop()
	}
}

// parseNoAds parses the noads plug in configuration.
// noads [/absolute/path/to/load] [log]
// noads [log] [/absolute/path/to/load]
//
// Block properties: reload <duration>, ui [address], ttl <duration|seconds>,
// querylog [keep].
func parseNoAds(c *caddy.Controller) (*NoAds, string, time.Duration, error) {
	na := &NoAds{ttl: defaultTTL}
	dir := defaultDir
	dirset := false
	vset := false
	reload := time.Duration(1 * time.Minute)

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
			if _, _, err := parseUIAddr(addr); err != nil {
				return c.Errf("invalid ui address %q: %v", addr, err)
			}
			na.uiAddr = addr
		case "ttl":
			if !c.NextArg() {
				return c.ArgErr()
			}
			ttl, err := parseTTL(c.Val())
			if err != nil {
				return c.Err(err.Error())
			}
			if c.NextArg() {
				return c.ArgErr()
			}
			na.ttl = ttl
		case "querylog":
			keep := defaultQueryLogKeep
			if c.NextArg() {
				k, err := parseKeep(c.Val())
				if err != nil {
					return c.Err(err.Error())
				}
				keep = k
			}
			if c.NextArg() {
				return c.ArgErr()
			}
			na.qlogKeep = keep
		case "safesearch":
			na.defSafeSearch = true
		case "rebind_protect", "rebindprotect":
			enabled := true
			if c.NextArg() {
				switch strings.ToLower(c.Val()) {
				case "off", "false", "0", "disabled":
					enabled = false
				case "on", "true", "1", "enabled":
					enabled = true
				default:
					return c.Errf("invalid rebind_protect %q: must be on or off", c.Val())
				}
			}
			na.defRebindProtect = &enabled
		case "block_mode", "blockmode":
			if !c.NextArg() {
				return c.ArgErr()
			}
			mode := strings.ToLower(c.Val())
			if mode != "zero" && mode != "nxdomain" && mode != "nodata" && mode != "default" {
				return c.Errf("invalid block_mode %q: must be zero, nxdomain, or nodata", mode)
			}
			na.defBlockMode = mode
		case "hosts_file", "hostsfile":
			if !c.NextArg() {
				return c.ArgErr()
			}
			p := filepath.Clean(c.Val())
			if !filepath.IsAbs(p) {
				return c.Errf("hosts_file must be an absolute path: %q", p)
			}
			if c.NextArg() {
				return c.ArgErr()
			}
			na.hostsFile = p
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

func parseTTL(val string) (uint32, error) {
	if v, err := strconv.ParseUint(val, 10, 32); err == nil {
		return uint32(v), nil
	}
	dur, err := time.ParseDuration(val)
	if err != nil {
		return 0, fmt.Errorf("invalid ttl %q: must be integer seconds or duration", val)
	}
	if dur < 0 {
		return 0, fmt.Errorf("invalid ttl %q: must be non-negative", val)
	}
	if dur > math.MaxUint32*time.Second {
		return 0, fmt.Errorf("invalid ttl %q: exceeds maximum value", val)
	}
	return uint32(dur / time.Second), nil
}
