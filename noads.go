// Package noads - yadda yadda
package noads

import (
	"bufio"
	"context"
	"fmt"
	"io/ioutil"
	"net"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/fsnotify/fsnotify"
	"github.com/miekg/dns"

	clog "github.com/coredns/coredns/plugin/pkg/log"
)

const _mapHint = 100000

var log = clog.NewWithPlugin("noads")

type NoAds struct {
	next    plugin.Handler
	blocked atomic.Value // map[string]bool
	dir     string
	watcher *fsnotify.Watcher // watches dir.
	verbose bool
}

// Name implements the plugin.Handler interface.
func (*NoAds) Name() string { return "noads" }

// ServeDNS implements the plugin.Handler interface.
func (na *NoAds) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	name := r.Question[0].Name
	if !na.blocked.Load().(map[string]bool)[name] {
		return plugin.NextOrFailure(na.Name(), na.next, ctx, w, r)
	}
	blockedRequests.Inc()
	if na.verbose {
		log.Infof("Blocking %q from %v", name, w.RemoteAddr())
	}

	m := &dns.Msg{}
	m.SetReply(r)
	qc := r.Question[0].Qclass
	qt := r.Question[0].Qtype
	if qc == dns.ClassINET && (qt == dns.TypeAAAA || qt == dns.TypeA) {
		m.Answer = []dns.RR{answer(name, qt)}
	} else {
		refusedRequests.WithLabelValues(dns.ClassToString[qc], dns.TypeToString[qt]).Inc()
		m.Rcode = dns.RcodeRefused
	}
	w.WriteMsg(m)
	return m.Rcode, nil
}

func answer(name string, rtype uint16) dns.RR {
	header := dns.RR_Header{
		Name:   name,
		Rrtype: rtype,
		Class:  dns.ClassINET,
		Ttl:    600,
	}

	if rtype == dns.TypeAAAA {
		return &dns.AAAA{
			Hdr:  header,
			AAAA: net.IPv6zero,
		}
	}
	return &dns.A{
		Hdr: header,
		A:   net.IPv4zero,
	}
}

// Modified by tests
var _updateWaitTime = 5 * time.Second
var _updateSkipInterval = 30 * time.Second

func (na *NoAds) watch() {
	waitTime := _updateWaitTime
	skipInterval := _updateSkipInterval
	lastUpdate := time.Now().Add(-skipInterval)
	for {
		select {
		case event, ok := <-na.watcher.Events:
			if !ok {
				return
			}
			if !strings.HasSuffix(event.Name, ".txt") {
				continue
			}
			if lastUpdate.Add(skipInterval).After(time.Now()) {
				continue
			}
			time.Sleep(waitTime)
			log.Infof("Updating blocked domains")
			m := make(map[string]bool, _mapHint)
			loadDir(na.dir, m)
			lastUpdate = time.Now()
			if len(m) == 0 {
				log.Warning("Cowardly refusing to load an empty set.")
				continue
			}
			na.blocked.Store(m)
			reloadTimestamp.WithLabelValues(lastUpdate.Format(time.RFC3339)).Set(float64(lastUpdate.Unix()))
			log.Info("Updated blocked domains.")
		case err, ok := <-na.watcher.Errors:
			if !ok {
				return
			}
			if err != nil {
				log.Warning(err)
			}
		}
	}
}

func (na *NoAds) AddPlugin(next plugin.Handler) plugin.Handler {
	na.next = next
	return na
}

func (na *NoAds) OnStartup() error {
	m := make(map[string]bool, _mapHint)
	loadDir(na.dir, m)
	na.blocked.Store(m)
	t := time.Now()
	reloadTimestamp.WithLabelValues(t.Format(time.RFC3339)).Set(float64(t.Unix()))
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("error creating watcher: %v", err)
	}
	if err := w.Add(na.dir); err != nil {
		w.Close()
		return fmt.Errorf("error adding watch(%q): %v", na.dir, err)
	}
	na.watcher = w
	go na.watch()
	return nil
}

func (na *NoAds) OnShutdown() error {
	if na.watcher != nil {
		na.watcher.Close()
	}
	return nil
}

func loadDir(dir string, m map[string]bool) {
	files, err := ioutil.ReadDir(dir)
	if err != nil {
		log.Warningf("Error reading dir %q: %v", dir, err)
		return
	}
	for _, f := range files {
		n := f.Name()
		if !strings.HasSuffix(n, ".txt") {
			continue
		}
		if err := loadFile(path.Join(dir, n), m); err != nil {
			log.Warningf("%v", err)
		}
	}
}

func loadFile(name string, m map[string]bool) error {
	f, err := os.Open(name)
	if err != nil {
		return fmt.Errorf("error reading %q: %v", name, err)
	}
	defer f.Close()
	b := bufio.NewReader(f)
	for err == nil {
		var h []byte
		if h, err = b.ReadBytes('\n'); len(h) > 0 {
			trail := 1
			if err != nil {
				trail = 0 // the last line does not end in LF
			}
			host := string(h[:len(h)-trail])
			if host != "" {
				m[host] = true
			}
		}
	}
	log.Infof("Added %d domains from %v", len(m), name)
	return nil
}
