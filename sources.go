package noads

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/gonzalop/noads/trie"
)

// Files in the blocklist directory besides baddomains.bin.
const (
	extraFile    = "extra.domains" // the user's own blocked domains
	allowFile    = "allow.domains" // domains never blocked
	settingsFile = "sources.json"  // which sources are off or paused
)

// source is where a block (or an exemption) comes from.
type source int

const (
	srcNone  source = -1
	srcLists source = iota - 1 // downloaded lists, from baddomains.bin or *.txt
	srcBlock                   // extra.domains
	srcAllow                   // allow.domains
	numSources
)

var sourceNames = [numSources]string{"lists", "block", "allow"}

func (s source) String() string {
	if s < 0 || s >= numSources {
		return ""
	}
	return sourceNames[s]
}

func parseSource(name string) (source, bool) {
	i := slices.Index(sourceNames[:], name)
	return source(i), i >= 0
}

// sourceState is safe for concurrent use; the zero value means on and not
// paused.
type sourceState struct {
	disabled    atomic.Bool
	pausedUntil atomic.Int64 // unix nanoseconds; 0 when not paused
	entries     atomic.Int64 // distinct entries in the loaded list
}

// active reports whether source s is on and not paused.
func (na *NoAds) active(s source) bool {
	st := &na.src[s]
	if st.disabled.Load() {
		return false
	}
	p := st.pausedUntil.Load()
	return p == 0 || time.Now().UnixNano() >= p
}

// pauseEnd returns when the pause of s ends, or the zero time.
func (na *NoAds) pauseEnd(s source) time.Time {
	p := na.src[s].pausedUntil.Load()
	if p == 0 || time.Now().UnixNano() >= p {
		return time.Time{}
	}
	return time.Unix(0, p)
}

// blockedBy returns the source that blocks name, or srcNone. The allowlist
// is only consulted for blocked names, which keeps the common path to the
// downloaded lists' lookup.
func (na *NoAds) blockedBy(name string) source {
	by := srcNone
	if tr, _ := na.blocked.Load().(*trie.Trie); tr != nil && na.active(srcLists) && tr.Search(name) {
		by = srcLists
	} else if tr := na.extra.Load(); tr != nil && na.active(srcBlock) && tr.Search(name) {
		by = srcBlock
	}
	if by != srcNone {
		if tr := na.allow.Load(); tr != nil && na.active(srcAllow) && tr.Search(name) {
			return srcNone
		}
	}
	return by
}

// loadUserLists loads extra.domains and allow.domains. On a read error the
// previous list is kept and false is returned so the load is retried.
func (na *NoAds) loadUserLists(dir string) bool {
	ok := true
	for _, l := range []struct {
		file string
		src  source
		dst  *atomic.Pointer[trie.Trie]
	}{{extraFile, srcBlock, &na.extra}, {allowFile, srcAllow, &na.allow}} {
		tr, err := loadListFile(filepath.Join(dir, l.file))
		if err != nil {
			log.Warningf("Failed to load %s, keeping the previous one: %v", l.file, err)
			ok = false
			continue
		}
		l.dst.Store(tr)
		na.src[l.src].entries.Store(int64(tr.Entries()))
	}
	return ok
}

// loadListFile builds a trie from a list file. A missing file gives an
// empty trie. "*.example.com" covers the domain and its subdomains, for
// blocking and allowing alike.
func loadListFile(path string) (*trie.Trie, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return trie.NewBuilder().Build(), nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	b := trie.NewBuilder()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		for _, d := range trie.HostsLineDomains(sc.Text()) {
			if err := b.Add(d); err != nil {
				log.Warningf("Rejected domain %q from %s: %v", d, path, err)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return b.Build(), nil
}

// settings is the content of sources.json.
type settings struct {
	Disabled []string `json:"disabled"`
	// Paused maps a source to when its pause ends. Expired pauses are
	// ignored on load.
	Paused map[string]time.Time `json:"paused,omitempty"`
}

// loadSettings applies sources.json. A missing file means all sources on
// and none paused.
func (na *NoAds) loadSettings(dir string) {
	data, err := os.ReadFile(filepath.Join(dir, settingsFile))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var s settings
	if err == nil {
		err = json.Unmarshal(data, &s)
	}
	if err != nil {
		log.Warningf("Ignoring %s: %v", settingsFile, err)
		return
	}
	now := time.Now()
	for i := range numSources {
		na.src[i].disabled.Store(slices.Contains(s.Disabled, i.String()))
		var until int64
		if t, ok := s.Paused[i.String()]; ok && t.After(now) {
			until = t.UnixNano()
		}
		na.src[i].pausedUntil.Store(until)
	}
}

// saveSettings writes the current on/off state and pauses to sources.json.
// The caller serializes calls.
func (na *NoAds) saveSettings(dir string) error {
	cur := settings{Paused: map[string]time.Time{}}
	for i := range numSources {
		if na.src[i].disabled.Load() {
			cur.Disabled = append(cur.Disabled, i.String())
		}
		if t := na.pauseEnd(i); !t.IsZero() {
			cur.Paused[i.String()] = t.UTC()
		}
	}
	data, err := json.MarshalIndent(cur, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, settingsFile), append(data, '\n'))
}
