package noads

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode"
)

// clientScope limits a source to some clients. A nil scope means every
// client.
type clientScope struct {
	// Except makes the source apply to every client but these.
	Except bool `json:"except,omitempty"`
	// Clients are IP addresses or subnets, each optionally followed by
	// "# note", in the form normalizeClients gives them.
	Clients []string `json:"clients"`

	prefixes []netip.Prefix
}

const (
	maxClients    = 256
	maxClientNote = 60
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
		if len([]rune(note)) > maxClientNote {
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
// saves it. The caller serializes calls.
func (na *NoAds) setClients(dir string, s *source, sc *clientScope) error {
	old := s.scope.Load()
	s.scope.Store(sc)
	if err := na.saveSettings(dir); err != nil {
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
	for _, s := range na.src.all() {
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
