// Package noads - yadda yadda
package noads

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io/ioutil"
	"net"
	"os"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/miekg/dns"

	"golang.org/x/crypto/blake2b"

	clog "github.com/coredns/coredns/plugin/pkg/log"
)

var log = clog.NewWithPlugin("noads")

type NoAds struct {
	next    plugin.Handler
	blocked atomic.Value // []uint64
	verbose bool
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
	k := key(name)
	a := na.blocked.Load().([]uint64)
	i := sort.Search(len(a), func(i int) bool { return a[i] >= k })
	return i < len(a) && a[i] == k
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
	ch := make(chan string)
	go func() {
		var m []uint64
		for s := range ch {
			k := key(s)
			m = append(m, k)
		}
		done <- m
	}()
	loadDir(dir, ch)
	close(ch)
	m := <-done
	sort.Sort(uint64Slice(m))
	return m
}

func loadDir(dir string, ch chan string) {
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
		if err := loadFile(path.Join(dir, n), ch); err != nil {
			log.Warningf("%v", err)
		}
	}
}

func key(s string) uint64 {
	hash, _ := blake2b.New(8, nil)
	hash.Write([]byte(s))
	binary.Write(hash, binary.BigEndian, len(s))
	return binary.BigEndian.Uint64(hash.Sum(nil))
}

func loadFile(name string, ch chan string) error {
	f, err := os.Open(name)
	if err != nil {
		return fmt.Errorf("error reading %q: %v", name, err)
	}
	defer f.Close()
	b := bufio.NewReader(f)
	count := 0
	for err == nil {
		var h []byte
		if h, err = b.ReadBytes('\n'); len(h) > 0 {
			trail := 1
			if err != nil {
				trail = 0 // the last line does not end in LF
			}
			host := string(h[:len(h)-trail])
			if host != "" {
				ch <- host
				count++
			}
		}
	}
	log.Infof("Added %d domains from %v", count, name)
	return nil
}

type uint64Slice []uint64

func (u uint64Slice) Len() int           { return len(u) }
func (u uint64Slice) Less(i, j int) bool { return u[i] < u[j] }
func (u uint64Slice) Swap(i, j int)      { u[i], u[j] = u[j], u[i] }
