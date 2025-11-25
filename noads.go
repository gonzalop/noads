// Package noads - yadda yadda
package noads

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/miekg/dns"
)

var log = clog.NewWithPlugin("noads")

type NoAds struct {
	next    plugin.Handler
	blocked atomic.Value // []uint64
	verbose bool
}

// Key returns a hash of the given string.
func Key(s string) uint64 {
	return xxhash.Sum64String(s)
}

// Name implements the plugin.Handler interface.
func (*NoAds) Name() string { return "noads" }

// ServeDNS implements the plugin.Handler interface.
func (na *NoAds) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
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
	k := Key(name)
	a := na.blocked.Load().([]uint64)
	_, found := slices.BinarySearch(a, k)
	return found
}

func (na *NoAds) AddPlugin(next plugin.Handler) plugin.Handler {
	na.next = next
	return na
}

func (na *NoAds) FromDir(dir string) error {
	na.blocked.Store(loadIntoSlice(dir))
	t := time.Now()
	reloadTimestamp.WithLabelValues(t.Format(time.RFC3339)).Set(float64(t.Unix()))
	return nil
}

func loadIntoSlice(dir string) []uint64 {
	done := make(chan []uint64, 1)
	ch := make(chan string, 1000)
	go func() {
		var m []uint64
		for s := range ch {
			k := Key(s)
			m = append(m, k)
		}
		done <- m
	}()
	loadDir(dir, ch)
	close(ch)
	m := <-done
	slices.Sort(m)
	return m
}

func loadDir(dir string, ch chan string) {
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
		p := filepath.Join(dir, n)
		file, err := os.Open(p)
		if err != nil {
			log.Warningf("Error reading %q: %v", p, err)
			continue
		}
		scanner := bufio.NewScanner(file)
		count := 0
		for scanner.Scan() {
			host := scanner.Text()
			if host != "" {
				ch <- host
				count++
			}
		}
		if err := scanner.Err(); err != nil {
			log.Warningf("Error scanning %q: %v", p, err)
		}
		log.Infof("Added %d domains from %v", count, p)
		file.Close()
	}
}
