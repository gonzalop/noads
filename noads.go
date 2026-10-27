// Package noads implements a CoreDNS plugin for blocking ad and malware domains.
package noads

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/gonzalop/noads/trie"
	"github.com/miekg/dns"
)

var log = clog.NewWithPlugin("noads")

type NoAds struct {
	next    plugin.Handler
	blocked atomic.Value // *trie.Trie
	verbose bool
}

// Name implements the plugin.Handler interface.
func (*NoAds) Name() string { return "noads" }

// ServeDNS implements the plugin.Handler interface.
func (na *NoAds) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	if r == nil || len(r.Question) == 0 {
		return plugin.NextOrFailure(na.Name(), na.next, ctx, w, r)
	}
	name := r.Question[0].Name
	if !na.isBlocked(name) {
		return plugin.NextOrFailure(na.Name(), na.next, ctx, w, r)
	}
	blockedRequests.Inc()
	if na.verbose {
		log.Infof("Blocking %q from client at %v", name, w.RemoteAddr())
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

func (na *NoAds) isBlocked(name string) bool {
	tr, ok := na.blocked.Load().(*trie.Trie)
	if !ok || tr == nil {
		return false
	}
	return tr.Search(name)
}

func (na *NoAds) AddPlugin(next plugin.Handler) plugin.Handler {
	na.next = next
	return na
}

func (na *NoAds) FromDir(dir string) error {
	// Try loading baddomains.bin first
	binPath := filepath.Join(dir, "baddomains.bin")
	if f, err := os.Open(binPath); err == nil {
		defer f.Close()
		tr := &trie.Trie{}
		if _, err := tr.ReadFrom(f); err == nil {
			na.blocked.Store(tr)
			t := time.Now()
			reloadTimestamp.Set(float64(t.Unix()))
			log.Infof("Loaded trie from %s (built: %v, entries: %d)", binPath, time.Unix(tr.BuildTime, 0).Format(time.RFC3339), len(tr.Nodes)-1)
			return nil
		}
		log.Warningf("Failed to read trie from %s, falling back to text files", binPath)
	}

	// Fallback to text files (for backward compatibility or debugging)
	builder := trie.NewBuilder()
	loadDirToBuilder(dir, builder)
	tr := builder.Build()
	na.blocked.Store(tr)

	t := time.Now()
	reloadTimestamp.Set(float64(t.Unix()))
	log.Infof("Loaded trie from text files (built: %v, entries: %d)", time.Unix(tr.BuildTime, 0).Format(time.RFC3339), len(tr.Nodes)-1)
	return nil
}

func loadDirToBuilder(dir string, b *trie.Builder) {
	files, err := os.ReadDir(dir)
	if err != nil {
		log.Warningf("Error reading dir %q: %v", dir, err)
		return
	}
	for _, f := range files {
		n := f.Name()
		if !strings.HasSuffix(n, ".txt") {
			continue
		}
		func() {
			p := filepath.Join(dir, n)
			file, err := os.Open(p)
			if err != nil {
				log.Warningf("Error reading %q: %v", p, err)
				return
			}
			defer file.Close()

			scanner := bufio.NewScanner(file)
			count := 0
			for scanner.Scan() {
				host := scanner.Text()
				if host != "" {
					if err := b.Add(host); err != nil {
						log.Warningf("Rejected domain %q from %s: %v", host, p, err)
						continue
					}
					count++
				}
			}
			if err := scanner.Err(); err != nil {
				log.Warningf("Error scanning %q: %v", p, err)
			}
			log.Infof("Added %d domains from %v", count, p)
		}()
	}
}
