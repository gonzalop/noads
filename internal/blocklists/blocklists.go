// Package blocklists describes the downloaded blocklists the builder
// compiles: the blocklists.json format, shared by the builder and the web
// UI, and the built-in defaults.
package blocklists

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"syscall"
	"time"
	"unicode/utf8"
)

// List is one downloadable blocklist.
type List struct {
	URL  string `json:"url"`
	Name string `json:"name,omitempty"`
	// Disabled lists are kept in the file but not downloaded.
	Disabled bool `json:"disabled,omitzero"`
}

// File is the content of blocklists.json.
type File struct {
	Lists []List `json:"lists"`
}

// Default is used when there is no blocklists.json and no -url flags.
var Default = []List{
	{URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts", Name: "StevenBlack hosts + fake news"},
	{URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", Name: "StevenBlack hosts"},
	{URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus.txt", Name: "HaGeZi Pro++ (wildcards)"},
}

const (
	// MaxListBytes bounds downloaded blocklists in both the builder and UI checker.
	MaxListBytes int64 = 50 << 20

	maxLists   = 100
	maxNameLen = 100
	maxURLLen  = 2048
)

// BuildStatus is the summary written by the builder (-status) and read by
// the UI and Prometheus metrics collector.
type BuildStatus struct {
	Version  string    `json:"version"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
	// Entries is the number of domains accepted from all sources. A domain
	// listed in several sources is counted once per source.
	Entries int `json:"entries"`
	// Allowed is the number of entries in the allowlist.
	Allowed int `json:"allowed"`
	Nodes   int `json:"nodes"`
	// Config says where the lists came from: "file" (-lists), "flags"
	// (-url) or "defaults".
	Config string       `json:"config"`
	Lists  []ListResult `json:"lists"`
}

// ListResult is the outcome for one downloaded list in BuildStatus.
type ListResult struct {
	URL     string `json:"url"`
	Name    string `json:"name,omitempty"`
	Entries int    `json:"entries"`
	// Status is "ok" (downloaded), "not_modified" (cache still current),
	// "stale" (download failed, the cached copy was used) or "error".
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	// Changed is when the list's content last changed, as far as the
	// cache knows: the time of the last download that brought new content.
	Changed time.Time `json:"changed,omitzero"`
}

// Load reads and validates a blocklists.json file. A missing file returns
// an error for which errors.Is(err, fs.ErrNotExist) is true.
func Load(path string) ([]List, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := Validate(f.Lists); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f.Lists, nil
}

// Validate checks that every list has an http(s) URL, that no URL repeats
// and that names and counts stay within limits.
func Validate(lists []List) error {
	if len(lists) > maxLists {
		return fmt.Errorf("too many lists (%d > %d)", len(lists), maxLists)
	}
	seen := map[string]bool{}
	for i, l := range lists {
		if err := ValidateURL(l.URL); err != nil {
			return fmt.Errorf("list %d: %w", i+1, err)
		}
		if seen[l.URL] {
			return fmt.Errorf("list %d: %s is listed twice", i+1, l.URL)
		}
		seen[l.URL] = true
		if utf8.RuneCountInString(l.Name) > maxNameLen {
			return fmt.Errorf("list %d: name longer than %d characters", i+1, maxNameLen)
		}
	}
	return nil
}

// ValidateURL accepts absolute http and https URLs.
func ValidateURL(raw string) error {
	if len(raw) > maxURLLen {
		return fmt.Errorf("URL longer than %d characters", maxURLLen)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("URL %q must start with http:// or https://", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("URL %q has no host", raw)
	}
	return nil
}

// Enabled returns the lists that are not disabled.
func Enabled(lists []List) []List {
	var out []List
	for _, l := range lists {
		if !l.Disabled {
			out = append(out, l)
		}
	}
	return out
}

// AllowAddr refuses loopback, link-local (cloud metadata 169.254.169.254),
// unspecified and multicast addresses. LAN addresses are allowed so lists may
// be hosted on the local network.
func AllowAddr(a netip.Addr) bool {
	return !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !a.IsMulticast()
}

// guardProxy wraps proxy so that requests it sends to a proxy are checked
// with allow first: the dialer only sees the proxy's address, so without
// this a proxy would fetch loopback or cloud metadata URLs for us. Names are
// resolved here to check them; the proxy resolves them again. A name that
// does not resolve here is left to the proxy, so networks where only the
// proxy can resolve names keep working.
func guardProxy(proxy func(*http.Request) (*url.URL, error), allow func(netip.Addr) bool) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		p, err := proxy(req)
		if p == nil || err != nil {
			return p, err
		}
		host := req.URL.Hostname()
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{a}
		} else if addrs, err = net.DefaultResolver.LookupNetIP(req.Context(), "ip", host); err != nil {
			return p, nil
		}
		for _, a := range addrs {
			if !allow(a.Unmap()) {
				return nil, fmt.Errorf("address %s is not allowed", a)
			}
		}
		return p, nil
	}
}

// NewClient returns an HTTP client that bounds each download to timeout,
// keeps redirects on http(s), and only connects to addresses accepted by
// allow (a nil allow refuses all addresses).
func NewClient(timeout time.Duration, allow func(netip.Addr) bool) *http.Client {
	if allow == nil {
		allow = func(netip.Addr) bool { return false }
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return ValidateURL(req.URL.String())
		},
		Transport: &http.Transport{
			Proxy: guardProxy(http.ProxyFromEnvironment, allow),
			DialContext: (&net.Dialer{
				Timeout: 10 * time.Second,
				// Runs on the resolved address of every connection, so it
				// also covers redirects and names that resolve to these.
				Control: func(_, address string, _ syscall.RawConn) error {
					ap, err := netip.ParseAddrPort(address)
					if err != nil {
						return err
					}
					if !allow(ap.Addr().Unmap()) {
						return fmt.Errorf("address %s is not allowed", ap.Addr())
					}
					return nil
				},
			}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
}
