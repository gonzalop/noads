package trie

import "strings"

// HostsLineDomains returns the domains named by one line of a blocklist.
// It accepts hosts-file lines ("0.0.0.0 example.com"), bare domains and
// adblock-style rules ("||example.com^"). Comments ("#", "!"), inline "#"
// comments and blank lines yield nothing. The domains are not validated; Builder.Add does that.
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
		domains = fields[1:]
	} else if len(fields) == 1 {
		domains = fields[:1]
	}
	for i, d := range domains {
		d = strings.TrimPrefix(d, "||")
		domains[i] = strings.TrimSuffix(d, "^")
	}
	return domains
}
