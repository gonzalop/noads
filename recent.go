package noads

import (
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type recentEntry struct {
	ID     uint64    `json:"id"` // increases by one per entry, from 1
	Time   time.Time `json:"time"`
	Name   string    `json:"name"`
	Via    string    `json:"via,omitempty"` // CNAME target that was blocked, if any
	Type   string    `json:"type"`
	Client string    `json:"client"`
	Alias  string    `json:"alias,omitempty"`
	Note   string    `json:"note,omitempty"`
	Source string    `json:"source"` // id of the source that blocked it
}

// recentLog keeps the last few blocked queries in a ring buffer.
type recentLog struct {
	mu   sync.Mutex
	buf  []recentEntry
	next int
	full bool
	seq  uint64 // id of the newest entry
	// clearID is seq at the last clear (0 if never), so pages can tell
	// that their rows were cleared.
	clearID uint64
}

func newRecentLog(n int) *recentLog { return &recentLog{buf: make([]recentEntry, n)} }

func (l *recentLog) size() int {
	if l == nil {
		return 0
	}
	return len(l.buf)
}

func (l *recentLog) add(name, via string, qtype uint16, client net.Addr, by string) {
	e := recentEntry{Time: time.Now().UTC(), Name: name, Via: via, Type: dns.TypeToString[qtype], Source: by}
	if ip := dnsClient(client); ip.IsValid() {
		e.Client = ip.String()
	} else if client != nil {
		e.Client = client.String()
		if host, _, err := net.SplitHostPort(e.Client); err == nil {
			e.Client = host
		}
	}
	l.mu.Lock()
	l.seq++
	e.ID = l.seq
	l.buf[l.next] = e
	l.next = (l.next + 1) % len(l.buf)
	if l.next == 0 {
		l.full = true
	}
	l.mu.Unlock()
}

// clear forgets all entries. Ids keep increasing.
func (l *recentLog) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	clear(l.buf)
	l.next, l.full = 0, false
	l.clearID = l.seq
}

// since returns the logged queries with an id above after, newest first,
// the id of the newest one and the clear id.
func (l *recentLog) since(after uint64) ([]recentEntry, uint64, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.next
	if l.full {
		n = len(l.buf)
	}
	out := []recentEntry{}
	for i := 1; i <= n; i++ {
		e := l.buf[(l.next-i+len(l.buf))%len(l.buf)]
		if e.ID <= after {
			break
		}
		out = append(out, e)
	}
	return out, l.seq, l.clearID
}

func (na *NoAds) recentBlocks(after uint64) (entries []recentEntry, last, cleared uint64, size int) {
	if na.recent == nil {
		return []recentEntry{}, 0, 0, 0
	}
	entries, last, cleared = na.recent.since(after)
	return entries, last, cleared, na.recent.size()
}

func (na *NoAds) clearRecent() {
	if na.recent != nil {
		na.recent.clear()
	}
}
