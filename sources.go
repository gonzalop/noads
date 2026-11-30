package noads

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gonzalop/noads/internal/trie"
)

// Files in the blocklist directory besides baddomains.bin.
const (
	readmeFile   = "README.md"     // state directory layout and documentation
	allowFile    = "allow.domains" // domains never blocked
	listsDir     = "lists"         // named block lists, <id>.domains
	settingsFile = "sources.json"  // named lists, and which sources are off or paused

	// extraFile was the single user block list before named lists. It is
	// copied into the first named list once and no longer read.
	extraFile = "extra.domains"
)

// Ids of the fixed sources. Named lists get ids derived from their names.
const (
	idDownloaded = "lists"
	idAllow      = "allow"
)

type sourceKind int

const (
	kindDownloaded sourceKind = iota // baddomains.bin or *.txt
	kindList                         // a named block list
	kindAllow                        // allow.domains
)

func (k sourceKind) String() string {
	return [...]string{"downloaded", "list", "allow"}[k]
}

// source is one place blocks, or exemptions, come from. Its state is safe
// for concurrent use; the zero value is on and not paused.
type source struct {
	id   string
	kind sourceKind
	name atomic.Pointer[string]
	tr   atomic.Pointer[trie.Trie]

	disabled    atomic.Bool
	pausedUntil atomic.Int64 // unix nanoseconds; 0 when not paused
	entries     atomic.Int64 // distinct entries in the loaded list
	blocked     atomic.Int64 // requests blocked by this source

	sched    atomic.Pointer[[]window] // when the source is active; nil or empty means always
	schedOff atomic.Bool              // outside its schedule, set by updateSchedules

	scope atomic.Pointer[clientScope] // the clients it applies to; nil means all
}

// schedule returns the source's windows; nil means always active.
func (s *source) schedule() []window {
	if p := s.sched.Load(); p != nil {
		return *p
	}
	return nil
}

func newSource(id, name string, kind sourceKind) *source {
	s := &source{id: id, kind: kind}
	s.name.Store(&name)
	return s
}

func (s *source) Name() string { return *s.name.Load() }

// active reports whether s is on, inside its schedule and not paused.
func (s *source) active() bool {
	if s.disabled.Load() || s.schedOff.Load() {
		return false
	}
	p := s.pausedUntil.Load()
	return p == 0 || time.Now().UnixNano() >= p
}

// pauseEndAt returns when the pause of s ends relative to now, or the zero time.
func (s *source) pauseEndAt(now time.Time) time.Time {
	p := s.pausedUntil.Load()
	if p == 0 || now.UnixNano() >= p {
		return time.Time{}
	}
	return time.Unix(0, p)
}

// pauseEnd returns when the pause of s ends, or the zero time.
func (s *source) pauseEnd() time.Time { return s.pauseEndAt(time.Now()) }

// sources holds the registry of sources. The slice is replaced, never
// changed, so lookups read it without locks.
// Lock order: mu before loadMu.
type sources struct {
	once       sync.Once
	list       atomic.Pointer[[]*source] // downloaded, named lists, allow
	downloaded *source
	allow      *source

	mu         sync.Mutex // serializes settings, list metadata, and directory file mutations
	loadMu     sync.Mutex // serializes loads from the directory
	stamp      string     // dirStamp of the last load, guarded by loadMu
	hostsStamp string     // stat stamp of hosts_file, guarded by loadMu

	loadedAt      atomic.Int64 // unix time of the last load
	totalBlocked  atomic.Int64 // requests blocked across all sources
	aliases       atomic.Pointer[clientAliases]
	hostsAliases  atomic.Pointer[hostsFileAliases]
	tempAllow     atomic.Pointer[map[string]time.Time]
	safeSearch    atomic.Bool
	rebindProtect atomic.Bool
	custom        atomic.Pointer[customHosts]
	blockMode     atomic.Pointer[string]
	ptrCache      ptrCache
}

// registries holds the sources of each directory.
var registries = struct {
	sync.Mutex
	m map[string]*sources
}{m: map[string]*sources{}}

// sharedSources returns the sources of the instances using dir. Server
// blocks with the same directory share them, so what the web UI changes
// applies to all of them, and a Corefile reload keeps them.
func sharedSources(dir string) *sources {
	dir = filepath.Clean(dir)
	registries.Lock()
	defer registries.Unlock()
	r := registries.m[dir]
	if r == nil {
		r = &sources{}
		registries.m[dir] = r
	}
	return r
}

func (r *sources) init() {
	r.once.Do(func() {
		r.rebindProtect.Store(true)
		r.downloaded = newSource(idDownloaded, "Downloaded lists", kindDownloaded)
		r.allow = newSource(idAllow, "Allowed domains", kindAllow)
		r.list.Store(&[]*source{r.downloaded, r.allow})
	})
}

func (r *sources) all() []*source {
	r.init()
	return *r.list.Load()
}

func (r *sources) get(id string) *source {
	for _, s := range r.all() {
		if s.id == id {
			return s
		}
	}
	return nil
}

// named returns the named block lists, in order.
func (r *sources) named() []*source {
	var out []*source
	for _, s := range r.all() {
		if s.kind == kindList {
			out = append(out, s)
		}
	}
	return out
}

// setNamed replaces the named lists, keeping the fixed sources around them.
func (r *sources) setNamed(named []*source) {
	r.init()
	l := append([]*source{r.downloaded}, named...)
	l = append(l, r.allow)
	r.list.Store(&l)
}

// blockedBy returns the source that blocks name for client, or nil. The
// allowlist is only consulted for blocked names, which keeps the common
// path short.
func (na *NoAds) blockedBy(name string, client netip.Addr) *source {
	var by *source
	for _, s := range na.reg().all() {
		if s.kind == kindAllow || !s.active() || !s.appliesTo(client) {
			continue
		}
		if tr := s.tr.Load(); tr != nil && tr.Search(name) {
			by = s
			break
		}
	}
	if by != nil && na.allowed(name, client) {
		return nil
	}
	return by
}

// allowed reports whether the allowlist is on, applies to client and has
// name. An allowed name is never blocked, not even through its CNAME chain.
func (na *NoAds) allowed(name string, client netip.Addr) bool {
	na.reg().init()
	if na.reg().isTempAllowed(name) {
		return true
	}
	a := na.reg().allow
	tr := a.tr.Load()
	return tr != nil && a.active() && a.appliesTo(client) && tr.Search(name)
}

func (r *sources) isTempAllowed(name string) bool {
	m := r.tempAllow.Load()
	if m == nil || len(*m) == 0 {
		return false
	}
	now := time.Now()
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	for d := n; d != ""; {
		if until, ok := (*m)[d]; ok && now.Before(until) {
			return true
		}
		if idx := strings.IndexByte(d, '.'); idx >= 0 {
			d = d[idx+1:]
		} else {
			break
		}
	}
	return false
}

// listRel returns the file of a named list or of the allowlist, relative
// to the blocklist directory.
func listRel(s *source) string {
	if s.kind == kindAllow {
		return allowFile
	}
	return filepath.Join(listsDir, s.id+".domains")
}

func listPath(dir string, s *source) string { return filepath.Join(dir, listRel(s)) }

// loadUserLists loads the named lists and allow.domains. On a read error
// the previous list is kept and false is returned so the load is retried.
func (na *NoAds) loadUserLists(dir string) bool {
	ok := true
	for _, s := range na.reg().all() {
		if s.kind == kindDownloaded {
			continue
		}
		tr, err := loadListFile(listPath(dir, s))
		if err != nil {
			log.Warningf("Failed to load %s, keeping the previous one: %v", s.Name(), err)
			ok = false
			continue
		}
		s.tr.Store(tr)
		s.entries.Store(int64(tr.Entries()))
	}
	return ok
}

// loadListFile builds a trie from a list file. A missing file gives an
// empty trie. "*.example.com" covers the domain and its subdomains, for
// blocking and allowing alike.
func loadListFile(path string) (*trie.Trie, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return trie.NewBuilder().Build(), nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	b := trie.NewBuilder()
	if _, err := trie.AddLines(f, b.Add, func(d string, err error) {
		log.Warningf("Rejected domain %q from %s: %v", d, path, err)
	}); err != nil {
		return nil, err
	}
	return b.Build(), nil
}

// settings is the content of sources.json.
type settings struct {
	Disabled []string `json:"disabled"`
	// Paused maps a source id to when its pause ends. Expired pauses are
	// ignored on load.
	Paused map[string]time.Time `json:"paused,omitempty"`
	// Lists are the named block lists, in order. Nil in files written
	// before named lists existed, which triggers the migration.
	Lists *[]listInfo `json:"lists,omitempty"`
	// Schedules maps a source id to the windows when it is active.
	Schedules map[string][]window `json:"schedules,omitempty"`
	// Clients maps a source id to the clients it applies to. Sources
	// without an entry apply to every client.
	Clients map[string]*clientScope `json:"clients,omitempty"`
	// QueryLogOff and QueryLogPaused stop the query log from the web UI:
	// until turned on again, or until a time (ignored once past, like
	// Paused). Forgotten while the Corefile has no querylog.
	QueryLogOff    bool       `json:"querylog_off,omitzero"`
	QueryLogPaused *time.Time `json:"querylog_paused,omitempty"`
	// QueryLogExclude are the clients whose queries are not logged, as
	// lines of a client list.
	QueryLogExclude []string `json:"querylog_exclude,omitempty"`
	// ClientAliases are the friendly names for client IP addresses, as
	// lines of "IP name".
	ClientAliases []string `json:"client_aliases,omitempty"`
	// TempAllow maps a domain to when its temporary unblock ends.
	TempAllow map[string]time.Time `json:"temp_allow,omitempty"`
	// SafeSearch enforces strict SafeSearch for major search engines.
	SafeSearch *bool `json:"safesearch,omitempty"`
	// RebindProtect blocks external domains from resolving to private IP ranges. Nil defaults to true.
	RebindProtect *bool `json:"rebind_protect,omitempty"`
	// BlockMode configures response for blocked domains: "zero", "nxdomain", or "nodata".
	BlockMode string `json:"block_mode,omitempty"`
}

type listInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

const (
	firstListID   = "blocked"
	firstListName = "Blocked domains"
)

// applyOptions initializes SafeSearch, rebind protection, and block mode from
// s (when non-nil) falling back to Corefile defaults and built-in defaults.
func (na *NoAds) applyOptions(r *sources, s *settings) {
	ss := na.defSafeSearch
	if s != nil && s.SafeSearch != nil {
		ss = *s.SafeSearch
	}
	r.safeSearch.Store(ss)

	rp := true
	if na.defRebindProtect != nil {
		rp = *na.defRebindProtect
	}
	if s != nil && s.RebindProtect != nil {
		rp = *s.RebindProtect
	}
	r.rebindProtect.Store(rp)

	bm := na.defBlockMode
	if s != nil && s.BlockMode != "" {
		bm = s.BlockMode
	}
	if bm != "" {
		r.blockMode.Store(&bm)
	} else {
		r.blockMode.Store(nil)
	}
}

// loadSettings reads sources.json: the named lists, and which sources are
// off or paused. On first use it creates the first named list.
func (na *NoAds) loadSettings(dir string) {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	na.loadSettingsLocked(dir)
}

func (na *NoAds) loadSettingsLocked(dir string) {
	ensureREADME(dir)

	var s settings
	data, err := os.ReadFile(filepath.Join(dir, settingsFile))
	if err == nil {
		err = json.Unmarshal(data, &s)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// Never write over a file we could not read: move it aside first.
		p := filepath.Join(dir, settingsFile)
		if rerr := os.Rename(p, p+".bad"); rerr != nil {
			log.Errorf("Ignoring %s: %v; could not move it aside: %v", settingsFile, err, rerr)
			return
		}
		log.Warningf("Ignoring %s: %v; moved it to %s.bad", settingsFile, err, settingsFile)
		if len(na.reg().named()) > 0 {
			// Already loaded (a reload): keep the current settings and
			// write them back, so the next load does not start over.
			if err := na.saveSettingsLocked(dir); err != nil {
				log.Warningf("Could not save %s: %v", settingsFile, err)
			}
			return
		}
		s = settings{}
	}

	migrate := s.Lists == nil
	if migrate {
		s.Lists = &[]listInfo{{ID: firstListID, Name: firstListName}}
		// The old single block list was called "block".
		for i, id := range s.Disabled {
			if id == "block" {
				s.Disabled[i] = firstListID
			}
		}
		if t, ok := s.Paused["block"]; ok {
			s.Paused[firstListID] = t
			delete(s.Paused, "block")
		}
		if err := migrateExtra(dir); err != nil {
			log.Warningf("Could not copy %s into the %q list: %v", extraFile, firstListName, err)
		}
	}

	// Lists already loaded (by another server block, or before a Corefile
	// reload) are updated in place, keeping their trie and counts.
	var named []*source
	for _, l := range *s.Lists {
		if !isSafeListID(l.ID) {
			log.Warningf("Ignoring list with invalid id %q in %s", l.ID, settingsFile)
			continue
		}
		src := na.reg().get(l.ID)
		if src == nil || src.kind != kindList {
			src = newSource(l.ID, l.Name, kindList)
		} else {
			src.name.Store(&l.Name)
		}
		named = append(named, src)
	}
	na.reg().setNamed(named)

	now := time.Now()
	for _, src := range na.reg().all() {
		src.disabled.Store(slices.Contains(s.Disabled, src.id))
		var until int64
		if t, ok := s.Paused[src.id]; ok && t.After(now) {
			until = t.UnixNano()
		}
		src.pausedUntil.Store(until)
		var sched []window
		if ws, ok := s.Schedules[src.id]; ok {
			if sched, err = validateSchedule(ws); err != nil {
				log.Warningf("Ignoring the schedule of %q in %s: %v", src.Name(), settingsFile, err)
			}
		}
		src.sched.Store(&sched)
		var scope *clientScope
		if c := s.Clients[src.id]; c != nil {
			if scope, err = parseClients(c.Clients, c.Except); err != nil {
				log.Warningf("Ignoring the clients of %q in %s: %v", src.Name(), settingsFile, err)
			}
		}
		src.scope.Store(scope)
	}
	na.updateSchedules(now)
	if l := na.qlog; l != nil {
		l.off.Store(s.QueryLogOff)
		var until int64
		if t := s.QueryLogPaused; t != nil && t.After(now) {
			until = t.UnixNano()
		}
		l.pausedUntil.Store(until)
		var sc *clientScope
		if len(s.QueryLogExclude) > 0 {
			if sc, err = parseClients(s.QueryLogExclude, false); err != nil {
				log.Warningf("Ignoring the clients not to log in %s: %v", settingsFile, err)
			}
		}
		l.exclude.Store(sc)
	}
	var al *clientAliases
	if len(s.ClientAliases) > 0 {
		if al, err = parseAliases(s.ClientAliases); err != nil {
			log.Warningf("Ignoring the client aliases in %s: %v", settingsFile, err)
		}
	}
	na.reg().aliases.Store(al)
	na.applyOptions(na.reg(), &s)
	if err := na.loadCustomHosts(dir); err != nil {
		log.Warningf("Ignoring %s: %v", customHostsFile, err)
	}
	if s.TempAllow != nil {
		temp := make(map[string]time.Time)
		for k, v := range s.TempAllow {
			if v.After(now) {
				temp[strings.ToLower(strings.TrimSuffix(k, "."))] = v
			}
		}
		na.reg().tempAllow.Store(&temp)
	} else {
		na.reg().tempAllow.Store(nil)
	}

	if migrate {
		if err := na.saveSettingsLocked(dir); err != nil {
			log.Warningf("Could not save %s: %v", settingsFile, err)
		}
	}
}

// migrateExtra creates the first named list's file from extra.domains,
// or empty without one, unless the file exists already. The old file is
// left in place.
func migrateExtra(dir string) error {
	dst := filepath.Join(dir, listsDir, firstListID+".domains")
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(dir, listsDir), 0755); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(dir, extraFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := writeFileAtomic(dst, data); err != nil {
		return err
	}
	if data != nil {
		log.Infof("Copied %s into the %q list; %s is no longer read", extraFile, firstListName, extraFile)
	}
	return nil
}

// ensureREADME writes a README.md describing the state directory's layout and
// files if one does not already exist.
func ensureREADME(dir string) {
	dst := filepath.Join(dir, readmeFile)
	if _, err := os.Stat(dst); err == nil {
		return
	}
	_ = os.WriteFile(dst, []byte(stateReadmeContent), 0644)
}

const stateReadmeContent = `# noads State Directory

This directory contains the runtime state, blocklists, and operational files for the noads CoreDNS ad-blocking plugin.

## Files and Directories

- **baddomains.bin**
  Compiled binary trie of blocked domains produced by ` + "`noads-builder`" + ` from remote feeds. Provides zero-allocation, high-performance domain matching.

- **lists/**
  Directory holding custom block lists (` + "`<id>.domains`" + `), formatted with one domain or hosts entry per line.
  - **lists/blocked.domains**: Default custom block list ("Blocked domains").
  - **lists/<id>.domains**: Additional custom block lists created via the Web UI or placed manually.

- **allow.domains**
  Allowlist of domains and subdomains exempt from blocking, one domain per line.

- **sources.json**
  Configuration state for sources: tracks enabled/disabled status, temporary pause durations, time-based schedules, client scopes (IPs/subnets), query log exclusions, and friendly client aliases.

- **rebuild.request**
  Trigger file watched by systemd (` + "`noads-builder.path`" + `) or the container entrypoint. Modifying or touching this file (` + "`touch rebuild.request`" + `) triggers an immediate download and rebuild by ` + "`noads-builder`" + `.

- **password**
  Web UI authentication password file (permissions 0600). When present, Web UI sessions require this password.

- **blocklists.json**
  Upstream blocklist feed URLs and settings managed via the Web UI Settings tab, read by ` + "`noads-builder`" + `.

- **last-build.json**
  JSON status report written by ` + "`noads-builder`" + ` after each build, detailing download success, rule counts, and compile timestamps.

- **querylog/**
  Directory containing DNS query logs (when ` + "`querylog`" + ` is configured in Corefile):
  - **YYYY-MM-DDTHH-MM-SSZ.jsonl.gz**: Compressed query logs, one JSON line per query and one file per hour, named by the UTC time of its first query.
  - **sum/YYYY-MM-DDTHHZ.json**: Hourly query statistics for the Web UI Queries tab.

- **README.md**
  This reference file describing the directory layout and purpose of each file.
`

// saveSettings writes the named lists, on/off state and pauses to
// sources.json.
func (na *NoAds) saveSettings(dir string) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	return na.saveSettingsLocked(dir)
}

func (na *NoAds) saveSettingsLocked(dir string) error {
	cur := settings{Disabled: []string{}, Paused: map[string]time.Time{}, Lists: &[]listInfo{}, Schedules: map[string][]window{}, Clients: map[string]*clientScope{}}
	for _, s := range na.reg().all() {
		if s.disabled.Load() {
			cur.Disabled = append(cur.Disabled, s.id)
		}
		if t := s.pauseEnd(); !t.IsZero() {
			cur.Paused[s.id] = t.UTC()
		}
		if s.kind == kindList {
			*cur.Lists = append(*cur.Lists, listInfo{ID: s.id, Name: s.Name()})
		}
		if ws := s.schedule(); len(ws) > 0 {
			cur.Schedules[s.id] = ws
		}
		if sc := s.scope.Load(); sc != nil {
			cur.Clients[s.id] = sc
		}
	}
	if l := na.qlog; l != nil {
		cur.QueryLogOff = l.off.Load()
		if t := l.pauseEnd(); !t.IsZero() {
			t = t.UTC()
			cur.QueryLogPaused = &t
		}
		if sc := l.exclude.Load(); sc != nil {
			cur.QueryLogExclude = sc.Clients
		}
	}
	if al := na.reg().aliases.Load(); al != nil {
		cur.ClientAliases = al.lines
	}
	ss := na.reg().safeSearch.Load()
	cur.SafeSearch = &ss
	rb := na.reg().rebindProtect.Load()
	cur.RebindProtect = &rb
	if bm := na.reg().blockMode.Load(); bm != nil && *bm != "" {
		cur.BlockMode = *bm
	}
	if m := na.reg().tempAllow.Load(); m != nil && len(*m) > 0 {
		now := time.Now()
		cur.TempAllow = make(map[string]time.Time)
		for k, v := range *m {
			if v.After(now) {
				cur.TempAllow[k] = v.UTC()
			}
		}
	}
	data, err := json.Marshal(cur, jsontext.WithIndent("  "))
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, settingsFile), append(data, '\n'))
}

// setTempAllow temporarily unblocks domain until the given time, or removes
// the temporary unblock if until is in the past.
func (na *NoAds) setTempAllow(dir, domain string, until time.Time) error {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return errors.New("empty domain")
	}
	reg := na.reg()
	reg.mu.Lock()
	defer reg.mu.Unlock()
	var old *map[string]time.Time
	for {
		old = reg.tempAllow.Load()
		m := make(map[string]time.Time)
		now := time.Now()
		if old != nil {
			for k, v := range *old {
				if v.After(now) {
					m[k] = v
				}
			}
		}
		if until.After(now) {
			m[domain] = until
		} else {
			delete(m, domain)
		}
		if reg.tempAllow.CompareAndSwap(old, &m) {
			break
		}
	}
	if err := na.saveSettingsLocked(dir); err != nil {
		reg.tempAllow.Store(old)
		return err
	}
	return nil
}

const maxListName = 60

// checkListName trims a list name and checks it is usable and unique.
func (na *NoAds) checkListName(name, except string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("the name is empty")
	}
	if utf8.RuneCountInString(name) > maxListName {
		return "", fmt.Errorf("the name is longer than %d characters", maxListName)
	}
	if strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "", errors.New("the name has control characters")
	}
	for _, s := range na.reg().all() {
		if s.id != except && strings.EqualFold(s.Name(), name) {
			return "", fmt.Errorf("there is already a list called %q", s.Name())
		}
	}
	return name, nil
}

// newListID makes a file-safe id from a name: "Social Media" becomes
// "social-media", with a number added if it is taken.
func (na *NoAds) newListID(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if b.Len() > 0 && !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if len(base) > 40 {
		base = strings.Trim(base[:40], "-")
	}
	if base == "" {
		base = "list"
	}
	id := base
	for n := 2; isReservedListID(id) || na.reg().get(id) != nil; n++ {
		id = fmt.Sprintf("%s-%d", base, n)
	}
	return id
}

func isReservedListID(id string) bool {
	return id == idDownloaded || id == idAllow || id == "custom" || id == "blocklists"
}

var (
	errUnknownSource = errors.New("unknown source")
	errNotNamedList  = errors.New("only named lists can be renamed")
)

// createList adds an empty named block list.
func (na *NoAds) createList(dir, name string) (*source, error) {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	name, err := na.checkListName(name, "")
	if err != nil {
		return nil, listNameError{err}
	}
	s := newSource(na.newListID(name), name, kindList)
	if err := os.MkdirAll(filepath.Join(dir, listsDir), 0755); err != nil {
		return nil, err
	}
	path := listPath(dir, s)
	if err := writeFileAtomic(path, nil); err != nil {
		return nil, err
	}
	s.tr.Store(trie.NewBuilder().Build())

	old := r.named()
	r.setNamed(append(slices.Clone(old), s))
	if err := na.saveSettingsLocked(dir); err != nil {
		r.setNamed(old)
		os.Remove(path)
		return nil, err
	}
	return s, nil
}

// deleteList removes a named list and its file.
func (na *NoAds) deleteList(dir string, s *source) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.get(s.id) != s {
		return errUnknownSource
	}
	old := r.named()
	r.setNamed(slices.DeleteFunc(slices.Clone(old), func(x *source) bool { return x == s }))
	if err := na.saveSettingsLocked(dir); err != nil {
		r.setNamed(old)
		return err
	}
	if err := os.Remove(listPath(dir, s)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Warningf("Could not delete the file of list %q: %v", s.Name(), err)
	}
	return nil
}

type listNameError struct{ err error }

func (e listNameError) Error() string { return e.err.Error() }
func (e listNameError) Unwrap() error { return e.err }

// updateSource renames and/or enables or disables a source and saves settings.
func (na *NoAds) updateSource(dir, id string, name *string, enabled *bool) (*source, error) {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.get(id)
	if s == nil {
		return nil, errUnknownSource
	}
	if name != nil && s.kind != kindList {
		return nil, errNotNamedList
	}
	oldName := s.Name()
	if name != nil {
		checked, err := na.checkListName(*name, s.id)
		if err != nil {
			return nil, listNameError{err}
		}
		s.name.Store(&checked)
	}
	oldDisabled := s.disabled.Load()
	if enabled != nil {
		s.disabled.Store(!*enabled)
	}
	if err := na.saveSettingsLocked(dir); err != nil {
		s.name.Store(&oldName)
		s.disabled.Store(oldDisabled)
		return nil, err
	}
	if name != nil {
		log.Infof("List %q renamed to %q from the web UI", oldName, s.Name())
	}
	if enabled != nil {
		log.Infof("Source %q turned %s from the web UI", s.Name(), map[bool]string{true: "on", false: "off"}[*enabled])
	}
	return s, nil
}

// pauseSources pauses one source (or all blocking sources when sourceID is empty)
// for d, or resumes when d == 0.
func (na *NoAds) pauseSources(dir, sourceID string, d time.Duration) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	var targets []*source
	if sourceID != "" {
		s := r.get(sourceID)
		if s == nil {
			return errUnknownSource
		}
		targets = []*source{s}
	} else {
		for _, s := range r.all() {
			if s.kind != kindAllow || d == 0 {
				targets = append(targets, s)
			}
		}
	}
	var until int64
	if d > 0 {
		until = time.Now().Add(d).UnixNano()
	}
	resumeAll := d == 0 && sourceID == ""
	prevPaused := make([]int64, len(targets))
	prevDisabled := make([]bool, len(targets))
	for i, s := range targets {
		prevPaused[i] = s.pausedUntil.Swap(until)
		if resumeAll {
			prevDisabled[i] = s.disabled.Swap(false)
		}
	}
	if err := na.saveSettingsLocked(dir); err != nil {
		for i, s := range targets {
			s.pausedUntil.Store(prevPaused[i])
			if resumeAll {
				s.disabled.Store(prevDisabled[i])
			}
		}
		return err
	}
	for _, s := range targets {
		if d > 0 {
			log.Infof("Source %q paused from the web UI for %v", s.Name(), d)
		} else {
			log.Infof("Source %q resumed from the web UI", s.Name())
		}
	}
	return nil
}

func (na *NoAds) setQueryLogExclude(dir string, sc *clientScope) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	old := na.qlog.exclude.Load()
	na.qlog.exclude.Store(sc)
	if err := na.saveSettingsLocked(dir); err != nil {
		na.qlog.exclude.Store(old)
		return err
	}
	return nil
}

func (na *NoAds) setClientAliases(dir string, al *clientAliases) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.aliases.Load()
	r.aliases.Store(al)
	if err := na.saveSettingsLocked(dir); err != nil {
		r.aliases.Store(old)
		return err
	}
	return nil
}

func (na *NoAds) setSafeSearch(dir string, enabled bool) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.safeSearch.Swap(enabled)
	if err := na.saveSettingsLocked(dir); err != nil {
		r.safeSearch.Store(old)
		return err
	}
	return nil
}

func (na *NoAds) setRebindProtect(dir string, enabled bool) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.rebindProtect.Swap(enabled)
	if err := na.saveSettingsLocked(dir); err != nil {
		r.rebindProtect.Store(old)
		return err
	}
	return nil
}

func (na *NoAds) setBlockMode(dir, mode string) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.blockMode.Swap(&mode)
	if err := na.saveSettingsLocked(dir); err != nil {
		r.blockMode.Store(old)
		return err
	}
	return nil
}

func (na *NoAds) setQueryLogState(dir string, off bool, until int64) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	oldOff := na.qlog.off.Swap(off)
	oldUntil := na.qlog.pausedUntil.Swap(until)
	if err := na.saveSettingsLocked(dir); err != nil {
		na.qlog.off.Store(oldOff)
		na.qlog.pausedUntil.Store(oldUntil)
		return err
	}
	return nil
}

// restoreBackup runs writeFiles and reloads settings and user lists while
// blocking both settings mutations and directory reloads.
func (na *NoAds) restoreBackup(dir string, writeFiles func() error) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loadMu.Lock()
	defer r.loadMu.Unlock()
	if err := writeFiles(); err != nil {
		return err
	}
	na.loadSettingsLocked(dir)
	if !na.loadUserLists(dir) {
		r.stamp = ""
	}
	return nil
}

func (s *source) isNamedList() bool { return s.kind == kindList }

func (s *source) info() sourceInfo { return s.infoAt(time.Now()) }

func (s *source) infoAt(now time.Time) sourceInfo {
	info := sourceInfo{
		ID:           s.id,
		Name:         s.Name(),
		Kind:         s.kind.String(),
		Enabled:      !s.disabled.Load(),
		Entries:      s.entries.Load(),
		Blocked:      s.blocked.Load(),
		Schedule:     s.schedule(),
		ScheduledOff: s.schedOff.Load(),
		Clients:      s.scope.Load(),
	}
	if t := s.pauseEndAt(now); !t.IsZero() {
		t = t.UTC()
		info.PausedUntil = &t
	}
	if info.Schedule == nil {
		info.Schedule = []window{}
	}
	if t := nextChange(info.Schedule, now); !t.IsZero() {
		info.NextChangeClock = t.Format("15:04")
		if t.YearDay() != now.YearDay() || t.Year() != now.Year() {
			info.NextChangeClock = t.Format("Mon 15:04")
		}
		t = t.UTC()
		info.NextChange = &t
	}
	return info
}

func (na *NoAds) withLock(fn func()) {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	fn()
}

func (na *NoAds) sourceByID(id string) *source { return na.reg().get(id) }

func (na *NoAds) editableListFile(id string) (string, bool) {
	if id == "custom" {
		return customHostsFile, true
	}
	s := na.reg().get(id)
	if s == nil || s.kind == kindDownloaded {
		return "", false
	}
	return listRel(s), true
}

func (na *NoAds) totalBlocked() int64 { return na.reg().totalBlocked.Load() }

func (na *NoAds) fillStatus(resp *statusResponse, now time.Time) {
	r := na.reg()
	mode := "zero"
	if bm := r.blockMode.Load(); bm != nil && *bm != "" {
		mode = *bm
	}
	resp.TotalBlocked = r.totalBlocked.Load()
	resp.SafeSearch = r.safeSearch.Load()
	resp.RebindProtect = r.rebindProtect.Load()
	resp.BlockMode = mode
	resp.QueryLog = na.qlog != nil && na.qlog.logging()
	for _, s := range r.all() {
		resp.Sources = append(resp.Sources, s.infoAt(now))
	}
	if ts := r.loadedAt.Load(); ts != 0 {
		t := time.Unix(ts, 0).UTC()
		resp.Blocklist.LoadedAt = &t
	}
	if m := r.tempAllow.Load(); m != nil && len(*m) > 0 {
		resp.TempAllow = make(map[string]time.Time)
		for k, v := range *m {
			if v.After(now) {
				resp.TempAllow[k] = v.UTC()
			}
		}
	}
	if r.downloaded != nil {
		if tr := r.downloaded.tr.Load(); tr != nil {
			resp.Blocklist.Nodes = tr.NodeCount()
			if tr.BuildTime != 0 {
				t := time.Unix(tr.BuildTime, 0).UTC()
				resp.Blocklist.BuiltAt = &t
			}
		}
	}
	if every := na.reloadEvery; every > 0 {
		next := time.Unix(0, na.lastCheck.Load()).Add(every)
		if next.Before(now) {
			next = now // a check is due now
		}
		resp.Reload = &reloadInfo{EverySeconds: every.Seconds(), NextCheck: next.UTC()}
	}
}

func (na *NoAds) inspectDomain(fqdn string, client netip.Addr) (byID string, applies, loaded map[string]bool, savedFiles map[string]string) {
	applies = map[string]bool{}
	loaded = map[string]bool{}
	savedFiles = map[string]string{}
	if by := na.blockedBy(fqdn, client); by != nil {
		byID = by.id
	}
	for _, s := range na.reg().all() {
		applies[s.id] = s.appliesTo(client)
		if tr := s.tr.Load(); tr != nil {
			loaded[s.id] = tr.Search(fqdn)
		}
		if s.kind != kindDownloaded {
			savedFiles[s.id] = listRel(s)
		}
	}
	return byID, applies, loaded, savedFiles
}

func (na *NoAds) collectBackup(dir string) backupData {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	b := backupData{
		Version:   1,
		Timestamp: time.Now().UTC(),
		Lists:     make(map[string]string),
	}
	if data, err := os.ReadFile(filepath.Join(dir, settingsFile)); err == nil {
		b.Sources = data
	}
	if data, err := os.ReadFile(filepath.Join(dir, blocklistsFile)); err == nil {
		b.Blocklists = data
	}
	if data, err := os.ReadFile(filepath.Join(dir, allowFile)); err == nil {
		b.Allow = string(data)
	}
	if data, err := os.ReadFile(filepath.Join(dir, customHostsFile)); err == nil {
		b.Custom = string(data)
	}
	for _, s := range r.all() {
		if s.kind == kindList {
			if data, err := os.ReadFile(listPath(dir, s)); err == nil {
				b.Lists[s.id] = string(data)
			}
		}
	}
	return b
}
