package trie

import "strings"

// hostsBoilerplate holds the names hosts files map to themselves (the
// "127.0.0.1 localhost" header of StevenBlack's lists, for example). They
// are not ad domains, and blocking them breaks local names.
var hostsBoilerplate = map[string]bool{
	"localhost":             true,
	"localhost.localdomain": true,
	"local":                 true,
	"broadcasthost":         true,
	"ip6-localhost":         true,
	"ip6-loopback":          true,
	"ip6-localnet":          true,
	"ip6-mcastprefix":       true,
	"ip6-allnodes":          true,
	"ip6-allrouters":        true,
	"ip6-allhosts":          true,
	"0.0.0.0":               true,
}

// HostsLineDomains returns the domains named by one line of a blocklist.
// It accepts hosts-file lines ("0.0.0.0 example.com"), bare domains and
// adblock-style rules ("||example.com^"). Comments ("#", "!"), inline "#"
// comments, blank lines and the standard hosts-file entries ("127.0.0.1
// localhost") yield nothing. The domains are not validated; Builder.Add
// does that.
func HostsLineDomains(line string) []string {
	// Drop inline comments ("0.0.0.0 ads.example # tracker").
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "!") {
		return nil
	}
	fields := strings.Fields(line)
	var domains []string
	if fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" {
		for _, d := range fields[1:] {
			if !hostsBoilerplate[strings.ToLower(d)] {
				domains = append(domains, d)
			}
		}
	} else if len(fields) == 1 {
		domains = fields[:1]
	}
	for i, d := range domains {
		d = strings.TrimPrefix(d, "||")
		domains[i] = strings.TrimSuffix(d, "^")
	}
	return domains
}
