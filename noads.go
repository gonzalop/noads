// Package noads implements a CoreDNS plugin for blocking ad and malware domains.
package noads

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/gonzalop/noads/internal/trie"
	"github.com/miekg/dns"
)

var log = clog.NewWithPlugin("noads")

type NoAds struct {
	next    plugin.Handler
	ttl     uint32 // TTL of blocked A/AAAA answers, in seconds
	verbose bool

	// src is shared by the instances using the same directory (see
	// sharedSources); use reg, which makes one for a zero NoAds.
	src     *sources
	srcOnce sync.Once

	uiAddr           string // listen address of the web UI; empty disables it
	reloadEvery      time.Duration
	lastCheck        atomic.Int64  // unix nanoseconds of the last reload check
	recent           *recentLog    // recently blocked queries; nil without the UI
	qlog             *queryLog     // nil without querylog
	qlogKeep         time.Duration // querylog's keep; 0 without querylog
	defSafeSearch    bool
	defRebindProtect *bool
	defBlockMode     string
}

// reg returns the sources na uses.
func (na *NoAds) reg() *sources {
	na.srcOnce.Do(func() {
		if na.src == nil {
			na.src = &sources{}
			na.src.safeSearch.Store(na.defSafeSearch)
			if na.defRebindProtect != nil {
				na.src.rebindProtect.Store(*na.defRebindProtect)
			} else {
				na.src.rebindProtect.Store(true)
			}
			if na.defBlockMode != "" {
				bm := na.defBlockMode
				na.src.blockMode.Store(&bm)
			}
		}
	})
	return na.src
}

// Name implements the plugin.Handler interface.
func (*NoAds) Name() string { return "noads" }

// ServeDNS implements the plugin.Handler interface.
func (na *NoAds) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	if r == nil || len(r.Question) == 0 {
		return plugin.NextOrFailure(na.Name(), na.next, ctx, w, r)
	}
	client := dnsClient(w.RemoteAddr())
	if na.qlog == nil || !na.qlog.logs(client) {
		return na.serve(ctx, w, r, client, nil)
	}
	start := time.Now()
	qw := &queryWriter{ResponseWriter: w}
	code, err := na.serve(ctx, qw, r, client, qw)
	rcode := code
	if qw.wrote {
		rcode = qw.rcode
	}
	q := r.Question[0]
	na.qlog.add(queryEntry{
		at: start.UnixNano(), dur: time.Since(start), name: q.Name, qtype: q.Qtype,
		client: client, rcode: rcode, result: qw.result, by: qw.by, via: qw.via,
	})
	return code, err
}

// serve answers r. qw, if not nil, is told why the answer was given.
func (na *NoAds) serve(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, client netip.Addr, qw *queryWriter) (int, error) {
	name := r.Question[0].Name
	if isSignalName(name) && !na.allowed(name, client) {
		if na.verbose {
			log.Infof("Answering NXDOMAIN for %q from client at %v", name, w.RemoteAddr())
		}
		if qw != nil {
			qw.result = resSignal
		}
		m := &dns.Msg{}
		m.SetRcode(r, dns.RcodeNameError)
		w.WriteMsg(m)
		return dns.RcodeNameError, nil
	}
	if rrs, exists := na.lookupCustom(name, r.Question[0].Qtype); exists {
		if qw != nil {
			qw.result = resForwarded
		}
		m := &dns.Msg{}
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = rrs
		w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	}
	if by := na.blockedBy(name, client); by != nil {
		return na.block(w, r, by, "")
	}
	if na.allowed(name, client) {
		if qw != nil {
			qw.result = resAllowed
		}
		return plugin.NextOrFailure(na.Name(), na.next, ctx, w, r)
	}
	if na.reg().safeSearch.Load() {
		if rrs, match := safeSearchRecords(name, r.Question[0].Qtype, na.ttl); match {
			if qw != nil {
				qw.result = resSafeSearch
			}
			m := &dns.Msg{}
			m.SetReply(r)
			m.Authoritative = true
			m.Answer = rrs
			w.WriteMsg(m)
			return dns.RcodeSuccess, nil
		}
	}
	return plugin.NextOrFailure(na.Name(), na.next, ctx, &cnameWriter{ResponseWriter: w, na: na, req: r, client: client}, r)
}

// signalNames are names whose NXDOMAIN tells clients not to go around
// this resolver: Firefox keeps its automatic DNS-over-HTTPS off, and
// Apple devices turn iCloud Private Relay off for this network.
var signalNames = []string{"use-application-dns.net.", "mask.icloud.com.", "mask-h2.icloud.com."}

func isSignalName(name string) bool {
	for _, n := range signalNames {
		if strings.EqualFold(name, n) {
			return true
		}
	}
	return false
}

// block answers r as blocked by source by. via is the CNAME target that
// matched, or empty if the queried name itself is listed.
func (na *NoAds) block(w dns.ResponseWriter, r *dns.Msg, by *source, via string) (int, error) {
	name := r.Question[0].Name
	blockedRequests.WithLabelValues(by.id).Inc()
	by.blocked.Add(1)
	na.reg().totalBlocked.Add(1)
	if qw, ok := w.(*queryWriter); ok {
		qw.result, qw.by, qw.via = resBlocked, by.id, via
		if via != "" {
			qw.result = resCNAME
		}
	}
	// Clients not to log are kept out of Recently blocked too.
	if na.recent != nil && (na.qlog == nil || !na.qlog.excluded(dnsClient(w.RemoteAddr()))) {
		na.recent.add(name, via, r.Question[0].Qtype, w.RemoteAddr(), by.id)
	}
	if na.verbose {
		if via != "" {
			log.Infof("Blocking %q (CNAME %q) from client at %v", name, via, w.RemoteAddr())
		} else {
			log.Infof("Blocking %q from client at %v", name, w.RemoteAddr())
		}
	}

	mode := "zero"
	if bm := na.reg().blockMode.Load(); bm != nil && *bm != "" {
		mode = *bm
	}

	m := &dns.Msg{}
	m.SetReply(r)
	qc := r.Question[0].Qclass
	qt := r.Question[0].Qtype
	switch mode {
	case "nxdomain":
		m.SetRcode(r, dns.RcodeNameError)
	case "nodata":
		// NOERROR with empty answer
	default:
		if qc == dns.ClassINET && (qt == dns.TypeAAAA || qt == dns.TypeA) {
			m.Answer = []dns.RR{na.answer(name, qt)}
		} else {
			// No records (NODATA). Clients take it as a normal answer, while
			// REFUSED can make them retry another resolver.
			refusedRequests.WithLabelValues(dns.ClassToString[qc], dns.TypeToString[qt]).Inc()
		}
	}
	w.WriteMsg(m)
	return m.Rcode, nil
}

// cnameWriter blocks an answer whose CNAME chain leads to a blocked name,
// so a tracker hidden behind a CNAME on the site's own domain is caught.
type cnameWriter struct {
	dns.ResponseWriter
	na     *NoAds
	req    *dns.Msg
	client netip.Addr
}

func (cw *cnameWriter) WriteMsg(res *dns.Msg) error {
	if res == nil {
		return cw.ResponseWriter.WriteMsg(nil)
	}
	for _, rr := range res.Answer {
		c, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		if by := cw.na.blockedBy(c.Target, cw.client); by != nil {
			cw.na.block(cw.ResponseWriter, cw.req, by, c.Target)
			return nil
		}
	}
	if cw.na.reg().rebindProtect.Load() && !res.Authoritative {
		var name string
		if cw.req != nil && len(cw.req.Question) > 0 {
			name = cw.req.Question[0].Name
		}
		if !isLocalDomain(name) && !cw.na.allowed(name, cw.client) {
			filterRebind(res)
		}
	}
	return cw.ResponseWriter.WriteMsg(res)
}

// defaultTTL is the default TTL of blocked answers, in seconds. It is short so
// that pausing or unblocking reaches clients that cached the answer.
const defaultTTL = 10

func (na *NoAds) answer(name string, rtype uint16) dns.RR {
	header := dns.RR_Header{
		Name:   name,
		Rrtype: rtype,
		Class:  dns.ClassINET,
		Ttl:    na.ttl,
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

// isBlocked reports whether name is blocked for a client that no client
// scope names.
func (na *NoAds) isBlocked(name string) bool { return na.blockedBy(name, netip.Addr{}) != nil }

func (na *NoAds) AddPlugin(next plugin.Handler) plugin.Handler {
	na.next = next
	return na
}

// ReloadIfChanged reloads the blocklists only if baddomains.bin, a .txt
// file, allow.domains or a named list was added, removed or modified since
// the last load. Instances sharing the sources share the stamp, so a
// change is loaded once.
func (na *NoAds) ReloadIfChanged(dir string) error {
	r := na.reg()
	r.loadMu.Lock()
	defer r.loadMu.Unlock()
	if dirStamp(dir) == r.stamp {
		return nil
	}
	return na.fromDir(dir)
}

// dirStamp summarizes the name, size and mtime of the files FromDir reads.
func dirStamp(dir string) string {
	var sb strings.Builder
	stamp := func(sub string, keep func(string) bool) {
		entries, err := os.ReadDir(filepath.Join(dir, sub))
		if err != nil {
			return
		}
		for _, e := range entries {
			if !keep(e.Name()) {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				continue
			}
			fmt.Fprintf(&sb, "%s:%d:%d;", filepath.Join(sub, e.Name()), fi.Size(), fi.ModTime().UnixNano())
		}
	}
	stamp("", func(n string) bool {
		return n == "baddomains.bin" || n == allowFile || strings.HasSuffix(n, ".txt")
	})
	stamp(listsDir, func(n string) bool { return strings.HasSuffix(n, ".domains") })
	return sb.String()
}

// FromDir loads the downloaded lists and the user's lists from dir.
func (na *NoAds) FromDir(dir string) error {
	r := na.reg()
	r.loadMu.Lock()
	defer r.loadMu.Unlock()
	return na.fromDir(dir)
}

// fromDir is FromDir with the sources' loadMu held.
func (na *NoAds) fromDir(dir string) error {
	r := na.reg()
	// Take the stamp before reading, so a change made while loading is
	// picked up on the next reload.
	r.stamp = dirStamp(dir)
	// Load both even if the first fails, so a bad baddomains.bin does not
	// also drop the user's lists and allowlist.
	dl := na.loadDownloaded(dir)
	ul := na.loadUserLists(dir)
	ok := dl && ul
	if !ok {
		r.stamp = "" // retry on the next reload
	}
	t := time.Now()
	na.reg().loadedAt.Store(t.Unix())
	if ok {
		reloadTimestamp.Set(float64(t.Unix()))
	}
	return nil
}

// loadDownloaded loads baddomains.bin, or the .txt files if it is missing.
// If baddomains.bin is there but unreadable, it keeps the lists already
// loaded, or falls back to the .txt files when nothing is loaded yet. It
// returns false if the load should be retried.
func (na *NoAds) loadDownloaded(dir string) bool {
	binPath := filepath.Join(dir, "baddomains.bin")
	ok := true
	if f, err := os.Open(binPath); err == nil {
		defer f.Close()
		tr := &trie.Trie{}
		if _, err := tr.ReadFrom(f); err == nil {
			na.reg().init()
			na.reg().downloaded.tr.Store(tr)
			na.reg().downloaded.entries.Store(int64(tr.Entries()))
			log.Infof("Loaded trie from %s (built: %v, entries: %d)", binPath, time.Unix(tr.BuildTime, 0).Format(time.RFC3339), len(tr.Nodes)-1)
			return true
		}
		log.Warningf("Failed to read trie from %s, falling back to text files", binPath)
		ok = false
	} else if !os.IsNotExist(err) {
		log.Warningf("Failed to open %s, falling back to text files: %v", binPath, err)
		ok = false
	}

	if !ok && na.reg().downloaded != nil && na.reg().downloaded.tr.Load() != nil {
		log.Warningf("Keeping the downloaded lists already loaded")
		return false
	}

	// Fallback to text files (for backward compatibility or debugging)
	builder := trie.NewBuilder()
	ok = loadDirToBuilder(dir, builder) && ok
	tr := builder.Build()
	na.reg().init()
	na.reg().downloaded.tr.Store(tr)
	na.reg().downloaded.entries.Store(int64(tr.Entries()))
	log.Infof("Loaded trie from text files (built: %v, entries: %d)", time.Unix(tr.BuildTime, 0).Format(time.RFC3339), len(tr.Nodes)-1)
	return ok
}

// loadDirToBuilder adds the .txt files in dir to b. It returns false if a
// file could not be read, so the load is retried, as for the named lists.
func loadDirToBuilder(dir string, b *trie.Builder) bool {
	files, err := os.ReadDir(dir)
	if err != nil {
		log.Warningf("Error reading dir %q: %v", dir, err)
		return true
	}
	ok := true
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".txt") {
			continue
		}
		p := filepath.Join(dir, f.Name())
		data, err := os.ReadFile(p)
		if err == nil {
			var n int
			n, err = trie.AddLines(bytes.NewReader(data), b.Add, func(d string, err error) {
				log.Warningf("Rejected domain %q from %s: %v", d, p, err)
			})
			log.Infof("Added %d domains from %v", n, p)
		}
		if err != nil {
			log.Warningf("Error reading %q: %v", p, err)
			ok = false
		}
	}
	return ok
}
