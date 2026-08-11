package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gonzalop/noads/trie"
)

var lists = []string{
	"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts",
	"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
	// "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro-compressed.txt",
	// "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.mini.txt",
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus.txt",
}

func main() {
	builder := trie.NewBuilder()

	// Load extra domains
	extraPath := "extra.domains"
	if _, err := os.Stat(extraPath); os.IsNotExist(err) {
		extraPath = "../extra.domains"
	}
	fmt.Printf("Loading extra domains from: %s\n", extraPath)
	if err := loadExtraDomains(builder, extraPath); err != nil {
		fmt.Printf("Warning: failed to load extra.domains: %v\n", err)
	} else {
		fmt.Printf("Successfully loaded extra.domains\n")
	}

	// Fetch and parse lists
	cacheDir := "tmp/cache"
	os.MkdirAll(cacheDir, 0755)

	for _, url := range lists {
		fmt.Printf("Fetching %s...\n", url)
		data, err := fetchWithCache(url, cacheDir)
		if err != nil {
			fmt.Printf("Error fetching %s: %v\n", url, err)
			continue
		}
		parseHosts(builder, data)
	}

	fmt.Println("Building trie...")
	tr := builder.Build()

	outFile := "baddomains.bin"
	f, err := os.Create(outFile)
	if err != nil {
		fmt.Printf("Error creating %s: %v\n", outFile, err)
		os.Exit(1)
	}
	defer f.Close()

	if err := tr.WriteTo(f); err != nil {
		fmt.Printf("Error writing trie: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Successfully created %s with %d nodes\n", outFile, len(tr.Nodes))
}

func fetchWithCache(url, cacheDir string) (io.Reader, error) {
	// Simple hash or escaped name for cache file
	cacheName := strings.ReplaceAll(strings.ReplaceAll(url, "/", "_"), ":", "_")
	cachePath := filepath.Join(cacheDir, cacheName)
	etagPath := cachePath + ".etag"

	etag, _ := os.ReadFile(etagPath)

	req, _ := http.NewRequest("GET", url, nil)
	if len(etag) > 0 {
		req.Header.Set("If-None-Match", string(etag))
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusNotModified {
		fmt.Println("  (not modified, using cache)")
		return os.Open(cachePath)
	}

	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("unexpected status: %s", resp.Status)
	}

	// Save ETag
	newETag := resp.Header.Get("ETag")
	if newETag != "" {
		os.WriteFile(etagPath, []byte(newETag), 0644)
	}

	// Save to cache and return
	f, err := os.Create(cachePath)
	if err != nil {
		return resp.Body, nil // Return body directly if cache fails
	}

	tee := io.TeeReader(resp.Body, f)
	return tee, nil
}

func parseHosts(b *trie.Builder, r io.Reader) {
	scanner := bufio.NewScanner(r)
	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		if fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" {
			for _, domain := range fields[1:] {
				if err := b.Add(domain); err != nil {
					fmt.Printf("  Rejected domain %q: %v\n", domain, err)
					continue
				}
				count++
			}
		} else if len(fields) == 1 {
			domain := fields[0]
			// Strip adblock syntax like ||example.com^
			domain = strings.TrimPrefix(domain, "||")
			domain = strings.TrimSuffix(domain, "^")
			if err := b.Add(domain); err != nil {
				fmt.Printf("  Rejected domain %q: %v\n", domain, err)
				continue
			}
			count++
		}
	}
	fmt.Printf("  Added %d domains\n", count)
}

func loadExtraDomains(b *trie.Builder, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}

		var domains []string
		if fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" {
			domains = fields[1:]
		} else if len(fields) == 1 {
			domains = []string{fields[0]}
		}

		for _, domain := range domains {
			domain = strings.TrimPrefix(domain, "||")
			domain = strings.TrimSuffix(domain, "^")
			fmt.Printf("  Adding from extra.domains: %q\n", domain)
			if err := b.Add(domain); err != nil {
				fmt.Printf("  Rejected extra domain %q: %v\n", domain, err)
				continue
			}
			count++
		}
	}
	fmt.Printf("  Added %d domains from extra.domains\n", count)
	return nil
}
