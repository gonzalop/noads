package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/gonzalop/noads/internal/blocklists"
	"github.com/gonzalop/noads/internal/trie"
)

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
	listsPath := flag.String("lists", "", "blocklists.json with the lists to download; if it exists it replaces -url and the defaults")
	var urls []string
	flag.Func("url", "blocklist URL to download (repeatable; replaces the default lists)", func(s string) error {
		urls = append(urls, s)
		return nil
	})
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	st := buildStatus{Version: version, Started: time.Now().UTC()}
	lists, config, err := resolveLists(*listsPath, urls)
	st.Config = config
	if err == nil {
		err = build(&st, *outFile, *extraPath, *allowPath, *cacheDir, lists)
	}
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
	// Config says where the lists came from: "file" (-lists), "flags"
	// (-url) or "defaults".
	Config string       `json:"config"`
	Lists  []listResult `json:"lists"`
}

// listResult is the outcome for one downloaded list.
type listResult struct {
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

// resolveLists picks the lists to download: blocklists.json if it exists,
// else the -url flags, else the defaults.
func resolveLists(listsPath string, urls []string) ([]blocklists.List, string, error) {
	if listsPath != "" {
		lists, err := blocklists.Load(listsPath)
		if err == nil {
			if len(urls) > 0 {
				fmt.Printf("Warning: %s exists, ignoring -url flags\n", listsPath)
			}
			enabled := blocklists.Enabled(lists)
			if len(enabled) == 0 {
				fmt.Printf("Warning: no enabled lists in %s\n", listsPath)
			}
			return enabled, "file", nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, "file", err
		}
	}
	if len(urls) > 0 {
		var lists []blocklists.List
		for _, u := range urls {
			lists = append(lists, blocklists.List{URL: u})
		}
		return lists, "flags", blocklists.Validate(lists)
	}
	return blocklists.Default, "defaults", nil
}

func build(st *buildStatus, outFile, extraPath, allowPath, cacheDir string, lists []blocklists.List) error {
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

	// Fetch and parse lists. A list that fails to download falls back to
	// its cached copy; without one the build fails, so a missing list
	// never replaces a good blocklist.
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		return fmt.Errorf("creating cache dir: %w", err)
	}
	for _, l := range lists {
		res := listResult{URL: l.URL, Name: l.Name, Status: "ok"}
		fmt.Printf("Fetching %s...\n", l.URL)
		data, notModified, err := fetchWithCache(l.URL, cacheDir)
		if notModified {
			res.Status = "not_modified"
		}
		if err != nil {
			cached, cerr := os.Open(cachePath(l.URL, cacheDir))
			if cerr != nil {
				res.Status, res.Error = "error", err.Error()
				st.Lists = append(st.Lists, res)
				return fmt.Errorf("fetching %s: %w (and no cached copy)", l.URL, err)
			}
			fmt.Printf("  Download failed (%v), using the cached copy\n", err)
			res.Status, res.Error = "stale", err.Error()
			data = cached
		}
		if fi, err := os.Stat(cachePath(l.URL, cacheDir)); err == nil {
			res.Changed = fi.ModTime().UTC()
		}
		n, err := parseHosts(builder, data)
		data.Close()
		if err != nil {
			// Drop the copy that does not parse, or its ETag would get a
			// "not modified" and the same failure on every later run.
			dropCache(l.URL, cacheDir)
			res.Status, res.Error = "error", err.Error()
			st.Lists = append(st.Lists, res)
			return fmt.Errorf("parsing %s: %w", l.URL, err)
		}
		res.Entries = n
		st.Lists = append(st.Lists, res)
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

var maxListBytes int64 = 50 << 20 // 50 MB, matching ui_blocklists.go maxCheckSize

// readerTo lets writeAtomic stream from a reader up to maxListBytes.
type readerTo struct{ io.Reader }

func (r readerTo) WriteTo(w io.Writer) (int64, error) {
	n, err := io.Copy(w, io.LimitReader(r.Reader, maxListBytes+1))
	if err == nil && n > maxListBytes {
		return n, fmt.Errorf("list exceeds %d MB limit", maxListBytes>>20)
	}
	return n, err
}

// httpClient bounds each download (connect, headers and body) to 30s.
var httpClient = &http.Client{Timeout: 30 * time.Second}

// cachePath is where the last good download of url is kept. The name is a
// hash of the URL, so different URLs never share a file.
func cachePath(url, cacheDir string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(cacheDir, hex.EncodeToString(sum[:]))
}

// dropCache removes the cached copy of url and its validators.
func dropCache(url, cacheDir string) {
	p := cachePath(url, cacheDir)
	for _, f := range []string{p + ".etag", p + ".lastmod", p} {
		os.Remove(f)
	}
}

// fetchWithCache downloads url into the cache and opens it. notModified is
// true when the server said the cached copy is current.
func fetchWithCache(url, cacheDir string) (rc io.ReadCloser, notModified bool, err error) {
	cachePath := cachePath(url, cacheDir)
	etagPath := cachePath + ".etag"
	lastModPath := cachePath + ".lastmod"

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, false, err
	}
	// Only trust the validators if the cached body they describe exists.
	// Both are sent when known; servers use the ETag and ignore the date
	// when they get both (RFC 9110, 13.2.2), so the date only helps with
	// servers that send no ETag.
	if _, err := os.Stat(cachePath); err == nil {
		if etag, _ := os.ReadFile(etagPath); len(etag) > 0 {
			req.Header.Set("If-None-Match", string(etag))
		}
		if lm, _ := os.ReadFile(lastModPath); len(lm) > 0 {
			if _, err := http.ParseTime(string(lm)); err == nil {
				req.Header.Set("If-Modified-Since", string(lm))
			}
		}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		fmt.Println("  (not modified, using cache)")
		f, err := os.Open(cachePath)
		return f, err == nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("unexpected status: %s", resp.Status)
	}

	// Replace the cache atomically and on disk before saving the
	// validators, so neither an interrupted download nor a crash can leave
	// a stale or empty body paired with a current ETag or date.
	os.Remove(etagPath)
	os.Remove(lastModPath)
	syncDir(cacheDir)
	oldSum, oldTime, hadOld := fileSum(cachePath)
	if err := writeAtomic(cachePath, readerTo{resp.Body}); err != nil {
		return nil, false, err
	}
	// The cache's modification time says when the list last changed, so a
	// download with the same content keeps the old time.
	if sum, _, ok := fileSum(cachePath); hadOld && ok && sum == oldSum {
		os.Chtimes(cachePath, time.Time{}, oldTime)
	}
	// Best effort: without them the list is just downloaded again.
	if etag := resp.Header.Get("ETag"); etag != "" {
		writeAtomic(etagPath, bytes.NewBufferString(etag))
	}
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if _, err := http.ParseTime(lm); err == nil {
			writeAtomic(lastModPath, bytes.NewBufferString(lm)) // kept verbatim, as servers expect it back
		}
	}
	f, err := os.Open(cachePath)
	return f, false, err
}

// rejects prints the first few rejected domains of a list, then how many
// more there were, so a list full of bad lines doesn't flood the output.
type rejects struct {
	what string // "domain" or "allowed domain"
	n    int
}

const maxShownRejects = 10

func (r *rejects) add(domain string, err error) {
	r.n++
	if r.n <= maxShownRejects {
		fmt.Printf("  Rejected %s %q: %v\n", r.what, domain, err)
	}
}

func (r *rejects) done() {
	if r.n > maxShownRejects {
		fmt.Printf("  ... and %d more rejected\n", r.n-maxShownRejects)
	}
}

// fileSum returns the SHA-256 and modification time of a file, and false
// if it can't be read.
func fileSum(path string) (sum [sha256.Size]byte, mod time.Time, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return sum, mod, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return sum, mod, false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, mod, false
	}
	h.Sum(sum[:0])
	return sum, fi.ModTime(), true
}

func parseHosts(b *trie.Builder, r io.Reader) (int, error) {
	scanner := bufio.NewScanner(r)
	count := 0
	rej := rejects{what: "domain"}
	for scanner.Scan() {
		for _, domain := range trie.HostsLineDomains(scanner.Text()) {
			if err := b.Add(domain); err != nil {
				rej.add(domain, err)
				continue
			}
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		return count, fmt.Errorf("scanner error: %w", err)
	}
	rej.done()
	// Every line rejected: not a blocklist (say, an HTML page served with
	// 200), which must not replace the list's domains with none.
	if count == 0 && rej.n > 0 {
		return 0, fmt.Errorf("no valid domains (%d rejected); not a blocklist?", rej.n)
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
	rej := rejects{what: "allowed domain"}
	for scanner.Scan() {
		for _, domain := range trie.HostsLineDomains(scanner.Text()) {
			if err := b.Allow(domain); err != nil {
				rej.add(domain, err)
				continue
			}
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		return count, fmt.Errorf("scanner error: %w", err)
	}
	rej.done()
	fmt.Printf("  Allowed %d domains\n", count)
	return count, nil
}
