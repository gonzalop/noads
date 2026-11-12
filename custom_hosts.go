package noads

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/miekg/dns"
)

const customHostsFile = "custom.hosts"

type customHosts struct {
	v4    map[string][]netip.Addr // lower FQDN -> IPv4s
	v6    map[string][]netip.Addr // lower FQDN -> IPv6s
	names map[string]bool         // names that exist
	ptrs  map[netip.Addr]string   // IP -> first hostname
}

// parseCustomHosts reads a hosts file. It fails only if reading fails.
func parseCustomHosts(r io.Reader) (*customHosts, error) {
	ch := &customHosts{
		v4:    make(map[string][]netip.Addr),
		v6:    make(map[string][]netip.Addr),
		names: make(map[string]bool),
		ptrs:  make(map[netip.Addr]string),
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
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		for i, name := range fields[1:] {
			name = strings.ToLower(strings.Trim(name, "."))
			if name == "" {
				continue
			}
			fqdn := name + "."
			ch.names[fqdn] = true
			if ip.Is4() {
				ch.v4[fqdn] = append(ch.v4[fqdn], ip)
			} else {
				ch.v6[fqdn] = append(ch.v6[fqdn], ip)
			}
			if i == 0 {
				if _, exists := ch.ptrs[ip]; !exists {
					ch.ptrs[ip] = name
				}
			}
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	return ch, nil
}

func (na *NoAds) loadCustomHosts(dir string) error {
	f, err := os.Open(filepath.Join(dir, customHostsFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			na.reg().custom.Store(&customHosts{
				v4:    make(map[string][]netip.Addr),
				v6:    make(map[string][]netip.Addr),
				names: make(map[string]bool),
				ptrs:  make(map[netip.Addr]string),
			})
			return nil
		}
		return err
	}
	defer f.Close()
	ch, err := parseCustomHosts(f)
	if err != nil {
		return err // keep the hosts loaded before, not a partly read file
	}
	na.reg().custom.Store(ch)
	return nil
}

// lookupCustom returns DNS answers for name, qtype, and qclass, and whether the name exists.
func (na *NoAds) lookupCustom(name string, qtype, qclass uint16) ([]dns.RR, bool) {
	if qclass != dns.ClassINET {
		return nil, false
	}
	ch := na.reg().custom.Load()
	if ch == nil {
		return nil, false
	}
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	if !ch.names[name] {
		return nil, false
	}
	var rrs []dns.RR
	if qtype == dns.TypeA || qtype == dns.TypeANY {
		for _, ip := range ch.v4[name] {
			rrs = append(rrs, &dns.A{
				Hdr: dns.RR_Header{
					Name:   name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    na.ttl,
				},
				A: net.IP(ip.AsSlice()),
			})
		}
	}
	if qtype == dns.TypeAAAA || qtype == dns.TypeANY {
		for _, ip := range ch.v6[name] {
			rrs = append(rrs, &dns.AAAA{
				Hdr: dns.RR_Header{
					Name:   name,
					Rrtype: dns.TypeAAAA,
					Class:  dns.ClassINET,
					Ttl:    na.ttl,
				},
				AAAA: net.IP(ip.AsSlice()),
			})
		}
	}
	return rrs, true
}

func validateCustomHosts(content string) []lineError {
	var errs []lineError
	sc := bufio.NewScanner(strings.NewReader(content))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if i := strings.IndexByte(t, '#'); i >= 0 {
			t = t[:i]
		}
		fields := strings.Fields(t)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 2 {
			errs = append(errs, lineError{n, line, "must have an IP address and at least one domain"})
			continue
		}
		if _, err := netip.ParseAddr(fields[0]); err != nil {
			errs = append(errs, lineError{n, line, "invalid IP address: " + fields[0]})
			continue
		}
		for _, name := range fields[1:] {
			name = strings.Trim(name, ".")
			if name == "" || strings.Contains(name, "/") || strings.Contains(name, ":") {
				errs = append(errs, lineError{n, line, "invalid domain name: " + name})
			}
		}
		if len(errs) >= 50 {
			break
		}
	}
	if err := sc.Err(); err != nil {
		errs = append(errs, lineError{0, "", err.Error()})
	}
	return errs
}
