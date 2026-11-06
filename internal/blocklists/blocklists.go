// Package blocklists describes the downloaded blocklists the builder
// compiles: the blocklists.json format, shared by the builder and the web
// UI, and the built-in defaults.
package blocklists

import (
	"encoding/json/v2"
	"fmt"
	"net/url"
	"os"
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
	maxLists   = 100
	maxNameLen = 100
	maxURLLen  = 2048
)

// Load reads and validates a blocklists.json file. A missing file returns
// an error for which errors.Is(err, os.ErrNotExist) is true.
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
		if len(l.Name) > maxNameLen {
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
