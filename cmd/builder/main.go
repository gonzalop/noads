package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gonzalop/noads/trie"
)

var defaultLists = []string{
	"https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts",
	"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
	// "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro-compressed.txt",
	// "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.mini.txt",
	"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus.txt",
}

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	outFile := flag.String("o", "baddomains.bin", "output file")
	// The noads plugin reads extra.domains and allow.domains itself, so it
	// can turn them on and off. These flags bake them into the output
	// instead, for other uses of the file.
	extraPath := flag.String("extra", "", "file with extra domains to block (default: none)")
	allowPath := flag.String("allow", "", "file with domains never to block (default: none)")
	cacheDir := flag.String("cache", "tmp/cache", "download cache directory")
	statusPath := flag.String("status", "", "write a JSON summary of this run to this file")
	var urls []string
	flag.Func("url", "blocklist URL to download (repeatable; replaces the default list)", func(s string) error {
		urls = append(urls, s)
		return nil
	})
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if len(urls) == 0 {
		urls = defaultLists
	}

	st := buildStatus{Version: version, Started: time.Now().UTC()}
	err := build(&st, *outFile, *extraPath, *allowPath, *cacheDir, urls)
	st.Finished = time.Now().UTC()
	st.OK = err == nil
	if err != nil {
		st.Error = err.Error()
	}
	if *statusPath != "" {
		if serr := writeStatus(*statusPath, &st); serr != nil {
			fmt.Fprintf(os.Stderr, "Error writing status %s: %v\n", *statusPath, serr)
		}
	}
	if err != nil {
		fatalf("%v", err)
	}
}

// buildStatus is the summary written by -status, so other tools (such as a
// web UI) can show the outcome of the last build.
type buildStatus struct {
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
}


func build(st *buildStatus, outFile, extraPath, allowPath, cacheDir string, urls []string) error {
	builder := trie.NewBuilder()

	var n int
	var err error
	if allowPath != "" {
		fmt.Printf("Loading allowed domains from: %s\n", allowPath)
		n, err = loadAllowDomains(builder, allowPath)
	}
	switch {
	case allowPath == "":
	case os.IsNotExist(err):
		fmt.Printf("No allowed domains file, skipping\n")
	case err != nil:
		return fmt.Errorf("loading allowed domains: %w", err)
	default:
		st.Allowed = n
	}

	if extraPath != "" {
		fmt.Printf("Loading extra domains from: %s\n", extraPath)
		n, err = loadExtraDomains(builder, extraPath)
	}
	switch {
	case extraPath == "":
	case os.IsNotExist(err):
		fmt.Printf("No extra domains file, skipping\n")
	case err != nil:
		return fmt.Errorf("loading extra domains: %w", err)
	default:
		st.Entries += n
	}

	// Fetch and parse lists. Any failure aborts so a partial list never
	// replaces a good one.
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		return fmt.Errorf("creating cache dir: %w", err)
	}
	for _, url := range urls {
		fmt.Printf("Fetching %s...\n", url)
		data, err := fetchWithCache(url, cacheDir)
		if err != nil {
			return fmt.Errorf("fetching %s: %w", url, err)
		}
		n, err := parseHosts(builder, data)
		data.Close()
		if err != nil {
			return fmt.Errorf("parsing %s: %w", url, err)
		}
		st.Entries += n
	}

	fmt.Println("Building trie...")
	tr := builder.Build()
	st.Nodes = len(tr.Nodes)

	if err := writeAtomic(outFile, tr); err != nil {
		return fmt.Errorf("writing %s: %w", outFile, err)
	}
	fmt.Printf("Successfully created %s with %d nodes\n", outFile, len(tr.Nodes))
	return nil
}

func writeStatus(path string, st *buildStatus) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, bytes.NewBuffer(append(data, '\n')))
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

// writeAtomic writes to a temp file next to path, flushes it to disk and
// renames it into place, so readers never see a partially written file,
// even after a crash. The result is world-readable so the DNS server can
// load it regardless of which user runs the builder.
func writeAtomic(path string, w io.WriterTo) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := w.WriteTo(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// syncDir flushes a directory so a rename into it survives a power loss.
// It is best effort: some filesystems cannot sync directories, and the
// rename has already happened.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// readerTo lets writeAtomic stream from a reader.
type readerTo struct{ io.Reader }

func (r readerTo) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, r.Reader) }

// httpClient bounds each download (connect, headers and body) to 30s.
var httpClient = &http.Client{Timeout: 30 * time.Second}

func fetchWithCache(url, cacheDir string) (io.ReadCloser, error) {
	cacheName := strings.NewReplacer("/", "_", ":", "_").Replace(url)
	cachePath := filepath.Join(cacheDir, cacheName)
	etagPath := cachePath + ".etag"

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	// Only trust the ETag if the cached body it describes exists.
	if _, err := os.Stat(cachePath); err == nil {
		if etag, _ := os.ReadFile(etagPath); len(etag) > 0 {
			req.Header.Set("If-None-Match", string(etag))
		}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		fmt.Println("  (not modified, using cache)")
		return os.Open(cachePath)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status: %s", resp.Status)
	}

	// Replace the cache atomically and on disk before saving the ETag, so
	// neither an interrupted download nor a crash can leave a stale or
	// empty body paired with a current ETag.
	os.Remove(etagPath)
	syncDir(cacheDir)
	if err := writeAtomic(cachePath, readerTo{resp.Body}); err != nil {
		return nil, err
	}
	if etag := resp.Header.Get("ETag"); etag != "" {
		writeAtomic(etagPath, bytes.NewBufferString(etag)) // best effort: without it the list is downloaded again
	}
	return os.Open(cachePath)
}

func parseHosts(b *trie.Builder, r io.Reader) (int, error) {
	scanner := bufio.NewScanner(r)
	count := 0
	for scanner.Scan() {
		for _, domain := range trie.HostsLineDomains(scanner.Text()) {
			if err := b.Add(domain); err != nil {
				fmt.Printf("  Rejected domain %q: %v\n", domain, err)
				continue
			}
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		return count, fmt.Errorf("scanner error: %w", err)
	}
	fmt.Printf("  Added %d domains\n", count)
	return count, nil
}

func loadExtraDomains(b *trie.Builder, path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	return parseHosts(b, f)
}

// loadAllowDomains reads the allowlist, which uses the same line format as
// blocklists. Allowed domains win over any block, whatever the order.
func loadAllowDomains(b *trie.Builder, path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		for _, domain := range trie.HostsLineDomains(scanner.Text()) {
			if err := b.Allow(domain); err != nil {
				fmt.Printf("  Rejected allowed domain %q: %v\n", domain, err)
				continue
			}
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		return count, fmt.Errorf("scanner error: %w", err)
	}
	fmt.Printf("  Allowed %d domains\n", count)
	return count, nil
}
