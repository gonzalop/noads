package noads

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// clientScope limits a source to some clients. A nil scope means every
// client.
type clientScope struct {
	// Except makes the source apply to every client but these.
	Except bool `json:"except,omitzero"`
	// Clients are IP addresses or subnets, each optionally followed by
	// "# note", in the form normalizeClients gives them.
	Clients []string `json:"clients"`

	prefixes []netip.Prefix
}

const (
	maxClients     = 256
	maxClientNote  = 60
	maxAliases     = 256
	maxClientAlias = 60
)

// parseClients checks client lines and returns the scope they make.
// Each line is an address or a subnet ("192.168.1.40", "10.0.0.0/24",
// "fd00::/8"), optionally followed by "# note". Blank lines are skipped.
func parseClients(lines []string, except bool) (*clientScope, error) {
	sc := &clientScope{Except: except, Clients: []string{}}
	for _, line := range lines {
		addr, note, _ := strings.Cut(line, "#")
		addr, note = strings.TrimSpace(addr), strings.TrimSpace(note)
		if addr == "" {
			if note != "" {
				return nil, fmt.Errorf("%q has a note but no address", line)
			}
			continue
		}
		p, err := parseClient(addr)
		if err != nil {
			return nil, err
		}
		if utf8.RuneCountInString(note) > maxClientNote {
			return nil, fmt.Errorf("the note of %s is longer than %d characters", addr, maxClientNote)
		}
		if strings.IndexFunc(note, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("the note of %s has control characters", addr)
		}
		s := clientString(p)
		if note != "" {
			s += " # " + note
		}
		sc.Clients = append(sc.Clients, s)
		sc.prefixes = append(sc.prefixes, p)
	}
	if len(sc.prefixes) == 0 {
		return nil, errors.New("no clients given")
	}
	if len(sc.prefixes) > maxClients {
		return nil, fmt.Errorf("more than %d clients", maxClients)
	}
	return sc, nil
}

// parseClient reads an address or a subnet. An IPv4 address mapped into
// IPv6 is taken as IPv4, as dnsClient does.
func parseClient(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an IP address or subnet", s)
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address or subnet", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// clientString shows a single address without its /32 or /128.
func clientString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// applies reports whether the scope covers client. A nil scope covers
// every client, and an invalid address (no client known) is covered only
// by nil and "except" scopes.
func (sc *clientScope) applies(client netip.Addr) bool {
	if sc == nil {
		return true
	}
	for _, p := range sc.prefixes {
		if p.Contains(client) {
			return !sc.Except
		}
	}
	return sc.Except
}

// dnsClient returns the IP address of a DNS client, or the zero address.
func dnsClient(a net.Addr) netip.Addr {
	var ap netip.AddrPort
	switch a := a.(type) {
	case *net.UDPAddr:
		ap = a.AddrPort()
	case *net.TCPAddr:
		ap = a.AddrPort()
	case nil:
		return netip.Addr{}
	default:
		ap, _ = netip.ParseAddrPort(a.String())
	}
	return ap.Addr().Unmap().WithZone("")
}

// appliesTo reports whether s covers client.
func (s *source) appliesTo(client netip.Addr) bool { return s.scope.Load().applies(client) }

// setClients limits s to some clients, or to none with a nil scope, and
// saves it.
func (na *NoAds) setClients(dir string, s *source, sc *clientScope) error {
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.get(s.id) != s {
		return errUnknownSource
	}
	old := s.scope.Load()
	s.scope.Store(sc)
	if err := na.saveSettingsLocked(dir); err != nil {
		s.scope.Store(old)
		return errors.Join(errors.New("not saved"), err)
	}
	return nil
}

// clientNotes maps the single addresses that client scopes name to their
// notes, so pages can show "tablet" next to 192.168.1.40.
func (na *NoAds) clientNotes() map[string]string {
	notes := map[string]string{}
	scopes := []*clientScope{}
	for _, s := range na.reg().all() {
		scopes = append(scopes, s.scope.Load())
	}
	if na.qlog != nil {
		scopes = append(scopes, na.qlog.exclude.Load()) // older queries may show them
	}
	for _, sc := range scopes {
		if sc == nil {
			continue
		}
		for _, line := range sc.Clients {
			addr, note, ok := strings.Cut(line, " # ")
			if _, seen := notes[addr]; ok && !seen && !strings.Contains(addr, "/") {
				notes[addr] = note
			}
		}
	}
	return notes
}

const (
	maxPTRCache    = 1024
	maxPTRLookups  = 4
	ptrCacheTTL    = time.Hour
	ptrNegativeTTL = time.Minute
)

var lookupPTR = func(ctx context.Context, ip string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, ip)
}

type ptrEntry struct {
	name    string
	expires time.Time
	pending bool
}

type ptrCache struct {
	once    sync.Once
	sem     chan struct{}
	mu      sync.Mutex
	entries map[string]ptrEntry
}

func (c *ptrCache) init() {
	c.once.Do(func() {
		c.sem = make(chan struct{}, maxPTRLookups)
		c.entries = make(map[string]ptrEntry)
	})
}

func (c *ptrCache) evictLocked(now time.Time) {
	var oldestKey string
	var oldestExp time.Time
	evicted := false
	for k, e := range c.entries {
		if e.pending {
			continue
		}
		if !now.Before(e.expires) {
			delete(c.entries, k)
			evicted = true
			continue
		}
		if oldestKey == "" || e.expires.Before(oldestExp) {
			oldestKey, oldestExp = k, e.expires
		}
	}
	if !evicted && oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

func (c *ptrCache) set(ip, name string, expires time.Time) {
	c.init()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[ip]; !ok && len(c.entries) >= maxPTRCache {
		c.evictLocked(time.Now())
	}
	c.entries[ip] = ptrEntry{name: name, expires: expires}
}

func (c *ptrCache) getOrLookup(ip string, now time.Time) string {
	c.init()
	c.mu.Lock()
	e, ok := c.entries[ip]
	if ok && (e.pending || now.Before(e.expires)) {
		c.mu.Unlock()
		return e.name
	}
	select {
	case c.sem <- struct{}{}:
	default:
		c.mu.Unlock()
		return e.name
	}
	if !ok && len(c.entries) >= maxPTRCache {
		c.evictLocked(now)
	}
	c.entries[ip] = ptrEntry{name: e.name, expires: e.expires, pending: true}
	c.mu.Unlock()

	fn := lookupPTR
	go func() {
		defer func() { <-c.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		names, err := fn(ctx, ip)
		var name string
		ttl := ptrNegativeTTL
		if err == nil && len(names) > 0 {
			name = strings.TrimSuffix(names[0], ".")
			ttl = ptrCacheTTL
		}
		c.set(ip, name, time.Now().Add(ttl))
	}()
	return e.name
}

func (c *ptrCache) snapshot(now time.Time) map[string]string {
	c.init()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]string)
	for k, e := range c.entries {
		if e.name != "" && now.Before(e.expires) {
			out[k] = e.name
		}
	}
	return out
}

// hostsFileAliases holds client IP <-> hostname mappings loaded from an
// external /etc/hosts-format file (configured via hosts_file).
type hostsFileAliases struct {
	byIP   map[string]string // normalized IP -> first hostname
	byName map[string]string // lower hostname -> first normalized IP
}

func parseHostsFileAliases(r io.Reader) (*hostsFileAliases, error) {
	ha := &hostsFileAliases{
		byIP:   make(map[string]string),
		byName: make(map[string]string),
	}
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := s.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil || ip.Zone() != "" {
			continue
		}
		ipStr := ip.Unmap().String()
		for _, raw := range fields[1:] {
			name := strings.ToLower(strings.Trim(raw, "."))
			if name == "" {
				continue
			}
			if _, exists := ha.byIP[ipStr]; !exists {
				ha.byIP[ipStr] = name
			}
			if _, exists := ha.byName[name]; !exists {
				ha.byName[name] = ipStr
			}
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	return ha, nil
}

// reloadHostsFileLocked reloads na.hostsFile if its size or mtime changed.
// Caller must hold na.reg().loadMu.
func (na *NoAds) reloadHostsFileLocked() {
	if na.hostsFile == "" {
		return
	}
	r := na.reg()
	fi, err := os.Stat(na.hostsFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			r.hostsAliases.Store(nil)
			r.hostsStamp = ""
			return
		}
		log.Warningf("stat hosts_file %s: %v", na.hostsFile, err)
		return
	}
	stamp := fmt.Sprintf("%s:%d:%d", na.hostsFile, fi.Size(), fi.ModTime().UnixNano())
	if stamp == r.hostsStamp {
		return
	}
	f, err := os.Open(na.hostsFile)
	if err != nil {
		log.Warningf("open hosts_file %s: %v", na.hostsFile, err)
		return
	}
	defer f.Close()
	ha, err := parseHostsFileAliases(f)
	if err != nil {
		log.Warningf("parse hosts_file %s: %v", na.hostsFile, err)
		return
	}
	r.hostsAliases.Store(ha)
	r.hostsStamp = stamp
}

// resolveClientName returns the friendly name for an IP address, checking
// manual aliases, custom hosts, hosts_file, and PTR reverse DNS. If
// unresolvable yet, it triggers an asynchronous PTR lookup.
func (na *NoAds) resolveClientName(ipStr string) string {
	if ipStr == "" {
		return ""
	}
	if al := na.reg().aliases.Load(); al != nil {
		if name := al.names[ipStr]; name != "" {
			return name
		}
	}
	if ch := na.reg().custom.Load(); ch != nil {
		if ip, err := netip.ParseAddr(ipStr); err == nil {
			if host := ch.ptrs[ip.Unmap()]; host != "" {
				return host
			}
		}
	}
	if ha := na.reg().hostsAliases.Load(); ha != nil {
		if name := ha.byIP[ipStr]; name != "" {
			return name
		}
	}
	return na.reg().ptrCache.getOrLookup(ipStr, time.Now())
}

// clientAliases returns the map of client IP to alias name, or nil if none.
func (na *NoAds) clientAliases() map[string]string {
	res := make(map[string]string)
	maps.Copy(res, na.reg().ptrCache.snapshot(time.Now()))
	if ha := na.reg().hostsAliases.Load(); ha != nil {
		maps.Copy(res, ha.byIP)
	}
	if ch := na.reg().custom.Load(); ch != nil {
		for ip, host := range ch.ptrs {
			res[ip.String()] = host
		}
	}
	if al := na.reg().aliases.Load(); al != nil {
		maps.Copy(res, al.names)
	}
	if len(res) == 0 {
		return nil
	}
	return res
}

// clientAliases maps client IP addresses to user-friendly alias names.
type clientAliases struct {
	lines []string          // normalized "IP name" lines for saving and display
	names map[string]string // ip string -> alias name
}

// parseAliases parses alias lines. Each line is an IP address followed by
// an alias name (separated by whitespace, "=", or "#"). Blank and comment
// lines are ignored.
func parseAliases(lines []string) (*clientAliases, error) {
	al := &clientAliases{
		lines: []string{},
		names: make(map[string]string),
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var addr, name string
		if before, after, ok := strings.Cut(line, "#"); ok {
			addr, name = before, after
		} else if before, after, ok := strings.Cut(line, "="); ok {
			addr, name = before, after
		} else {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				addr = fields[0]
				name = strings.TrimSpace(line[len(fields[0]):])
			} else {
				addr = line
			}
		}
		addr = strings.TrimSpace(addr)
		name = strings.TrimSpace(name)
		if addr == "" {
			continue
		}
		if name == "" {
			return nil, fmt.Errorf("%q has an address but no alias name", line)
		}
		if strings.Contains(addr, "/") {
			return nil, fmt.Errorf("%q is a subnet; aliases must be single IP addresses", addr)
		}
		ip, err := netip.ParseAddr(addr)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("%q is not a valid IP address", addr)
		}
		ip = ip.Unmap()
		ipStr := ip.String()
		if utf8.RuneCountInString(name) > maxClientAlias {
			return nil, fmt.Errorf("the alias of %s is longer than %d characters", ipStr, maxClientAlias)
		}
		if strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("the alias of %s has control characters", ipStr)
		}
		if _, exists := al.names[ipStr]; exists {
			return nil, fmt.Errorf("duplicate alias for %s", ipStr)
		}
		al.names[ipStr] = name
		al.lines = append(al.lines, ipStr+" "+name)
	}
	if len(al.names) > maxAliases {
		return nil, fmt.Errorf("more than %d aliases", maxAliases)
	}
	if len(al.names) == 0 {
		return nil, nil
	}
	return al, nil
}

// clientIP returns the IP address corresponding to an alias name (case-insensitive),
// or the original string if not found.
func (na *NoAds) clientIP(query string) string {
	query = strings.TrimSpace(query)
	if query == "" {
		return ""
	}
	if al := na.reg().aliases.Load(); al != nil {
		for ip, name := range al.names {
			if strings.EqualFold(name, query) {
				return ip
			}
		}
	}
	if ha := na.reg().hostsAliases.Load(); ha != nil {
		if ip := ha.byName[strings.ToLower(strings.Trim(query, "."))]; ip != "" {
			return ip
		}
	}
	return query
}
