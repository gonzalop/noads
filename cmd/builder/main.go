// builder downloads blocklists and compiles them into a serialized packed trie.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gonzalop/noads/internal/atomicfile"
	"github.com/gonzalop/noads/internal/blocklists"
	"github.com/gonzalop/noads/internal/trie"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	fset := flag.NewFlagSet("noads-builder", flag.ContinueOnError)
	fset.SetOutput(stderr)
	showVersion := fset.Bool("version", false, "print version and exit")
	outFile := fset.String("o", "baddomains.bin", "output file")
	// The noads plugin reads custom block lists and allow.domains itself, so it
	// can turn them on and off. These flags bake them into the output
	// instead, for other uses of the file.
	extraPath := fset.String("extra", "", "file with extra domains to block (default: none)")
	allowPath := fset.String("allow", "", "file with domains never to block (default: none)")
	cacheDir := fset.String("cache", "tmp/cache", "download cache directory")
	statusPath := fset.String("status", "", "write a JSON summary of this run to this file")
	listsPath := fset.String("lists", "", "blocklists.json with the lists to download; if it exists it replaces -url and the defaults")
	var urls []string
	fset.Func("url", "blocklist URL to download (repeatable; replaces the default lists)", func(s string) error {
		urls = append(urls, s)
		return nil
	})
	if err := fset.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return nil
	}

	st := blocklists.BuildStatus{Version: version, Started: time.Now().UTC()}
	lists, config, err := resolveLists(stderr, *listsPath, urls)
	st.Config = config
	if err == nil {
		err = build(ctx, stdout, &st, *outFile, *extraPath, *allowPath, *cacheDir, lists)
	}
	st.Finished = time.Now().UTC()
	st.OK = err == nil
	if err != nil {
		st.Error = err.Error()
	}
	if *statusPath != "" {
		if serr := writeStatus(*statusPath, &st); serr != nil {
			fmt.Fprintf(stderr, "Error writing status %s: %v\n", *statusPath, serr)
		}
	}
	return err
}

// resolveLists picks the lists to download: blocklists.json if it exists,
// else the -url flags, else the defaults.
func resolveLists(stderr io.Writer, listsPath string, urls []string) ([]blocklists.List, string, error) {
	if listsPath != "" {
		lists, err := blocklists.Load(listsPath)
		if err == nil {
			if len(urls) > 0 {
				fmt.Fprintf(stderr, "Warning: %s exists, ignoring -url flags\n", listsPath)
			}
			enabled := blocklists.Enabled(lists)
			if len(enabled) == 0 {
				fmt.Fprintf(stderr, "Warning: no enabled lists in %s\n", listsPath)
			}
			return enabled, "file", nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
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

func build(ctx context.Context, stdout io.Writer, st *blocklists.BuildStatus, outFile, extraPath, allowPath, cacheDir string, lists []blocklists.List) error {
	builder := trie.NewBuilder()

	var n int
	var err error
	if allowPath != "" {
		fmt.Fprintf(stdout, "Loading allowed domains from: %s\n", allowPath)
		n, err = loadAllowDomains(stdout, builder, allowPath)
	}
	switch {
	case allowPath == "":
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(stdout, "No allowed domains file, skipping\n")
	case err != nil:
		return fmt.Errorf("loading allowed domains: %w", err)
	default:
		st.Allowed = n
	}

	if extraPath != "" {
		fmt.Fprintf(stdout, "Loading extra domains from: %s\n", extraPath)
		n, err = loadExtraDomains(stdout, builder, extraPath)
	}
	switch {
	case extraPath == "":
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(stdout, "No extra domains file, skipping\n")
	case err != nil:
		return fmt.Errorf("loading extra domains: %w", err)
	default:
		st.Entries += n
	}

	// Fetch and parse lists. A list that fails to download or parse falls back
	// to its cached copy; without one the build fails, so a missing or broken
	// list never replaces a good blocklist.
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		return fmt.Errorf("creating cache dir: %w", err)
	}
	for _, l := range lists {
		res := blocklists.ListResult{URL: l.URL, Name: l.Name, Status: "ok"}
		fmt.Fprintf(stdout, "Fetching %s...\n", l.URL)
		cp := cachePath(l.URL, cacheDir)
		fetched, err := fetchWithCache(ctx, stdout, l.URL, cacheDir)
		if err != nil {
			if ctx.Err() != nil {
				res.Status, res.Error = "error", err.Error()
				st.Lists = append(st.Lists, res)
				return err
			}
			cached, cerr := os.Open(cp)
			if cerr != nil {
				res.Status, res.Error = "error", err.Error()
				st.Lists = append(st.Lists, res)
				return fmt.Errorf("fetching %s: %w (and no cached copy)", l.URL, err)
			}
			fmt.Fprintf(stdout, "  Download failed (%v), using the cached copy\n", err)
			res.Status, res.Error = "stale", err.Error()
			fetched = &stagedFetch{rc: cached, cachePath: cp}
		} else if fetched.notModified {
			res.Status = "not_modified"
		}

		fromCache := fetched.tmpPath == ""
		n, perr := parseHosts(stdout, builder, fetched.rc)
		fetched.rc.Close()
		if perr != nil && !fromCache {
			// A fresh download did not parse; discard the staged copy so the
			// previous cache and its validators stay intact, and fall back to
			// the cached copy when nothing from the bad download was added.
			fetched.discard()
			if n == 0 {
				if cached, cerr := os.Open(cp); cerr == nil {
					fmt.Fprintf(stdout, "  Downloaded list invalid (%v), using the cached copy\n", perr)
					res.Status, res.Error = "stale", perr.Error()
					fromCache = true
					fetched = &stagedFetch{rc: cached, cachePath: cp}
					n, perr = parseHosts(stdout, builder, fetched.rc)
					fetched.rc.Close()
				}
			}
		}
		if perr != nil {
			// Drop an unparseable cached copy, or its ETag would get a
			// "not modified" and the same failure on every later run.
			if fromCache {
				dropCache(l.URL, cacheDir)
			}
			res.Status, res.Error = "error", perr.Error()
			st.Lists = append(st.Lists, res)
			return fmt.Errorf("parsing %s: %w", l.URL, perr)
		}
		if err := fetched.commit(); err != nil {
			res.Status, res.Error = "error", err.Error()
			st.Lists = append(st.Lists, res)
			return fmt.Errorf("caching %s: %w", l.URL, err)
		}
		if fi, err := os.Stat(cp); err == nil {
			res.Changed = fi.ModTime().UTC()
		}
		res.Entries = n
		st.Lists = append(st.Lists, res)
		st.Entries += n
	}

	fmt.Fprintln(stdout, "Building trie...")
	tr := builder.Build()
	st.Nodes = tr.NodeCount()

	// World-readable, so CoreDNS can load it whatever user runs the builder.
	if err := atomicfile.Write(outFile, tr, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", outFile, err)
	}
	fmt.Fprintf(stdout, "Successfully created %s with %d nodes\n", outFile, tr.NodeCount())
	return nil
}

func writeStatus(path string, st *blocklists.BuildStatus) error {
	data, err := json.Marshal(st, jsontext.WithIndent("  "))
	if err != nil {
		return err
	}
	return atomicfile.Write(path, bytes.NewBuffer(append(data, '\n')), 0o644)
}

var maxListBytes = blocklists.MaxListBytes

// readerTo lets atomicfile.Write stream from a reader up to maxListBytes.
type readerTo struct{ io.Reader }

func (r readerTo) WriteTo(w io.Writer) (int64, error) {
	n, err := io.Copy(w, io.LimitReader(r.Reader, maxListBytes+1))
	if err == nil && n > maxListBytes {
		return n, fmt.Errorf("list exceeds %d MB limit", maxListBytes>>20)
	}
	return n, err
}

var allowAddr = blocklists.AllowAddr

// httpClient bounds each download (connect, headers and body) to 30s and
// refuses loopback, link-local (cloud metadata), unspecified and multicast
// addresses, including across redirects.
var httpClient = blocklists.NewClient(30*time.Second, func(a netip.Addr) bool {
	return allowAddr(a)
})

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

// stagedFetch is a list body opened for parsing. For a fresh 200 download,
// the body is written to a temp file in the cache directory and only replaces
// the cached copy and its validators once commit is called.
type stagedFetch struct {
	rc          io.ReadCloser
	notModified bool
	tmpPath     string
	cachePath   string
	etag        string
	lastMod     string
}

func (s *stagedFetch) commit() error {
	if s.tmpPath == "" {
		return nil
	}
	cacheDir := filepath.Dir(s.cachePath)
	etagPath := s.cachePath + ".etag"
	lastModPath := s.cachePath + ".lastmod"

	// Replace the cache atomically and on disk before saving the
	// validators, so neither an interrupted write nor a crash can leave
	// a stale or empty body paired with a current ETag or date.
	os.Remove(etagPath)
	os.Remove(lastModPath)
	atomicfile.SyncDir(cacheDir)
	oldSum, oldTime, hadOld := fileSum(s.cachePath)
	if err := os.Rename(s.tmpPath, s.cachePath); err != nil {
		s.discard()
		return err
	}
	s.tmpPath = ""
	atomicfile.SyncDir(cacheDir)
	// The cache's modification time says when the list last changed, so a
	// download with the same content keeps the old time.
	if hadOld {
		if sum, _, ok := fileSum(s.cachePath); ok && sum == oldSum {
			os.Chtimes(s.cachePath, time.Time{}, oldTime)
		}
	}
	// Best effort: without them the list is just downloaded again.
	if s.etag != "" {
		atomicfile.Write(etagPath, bytes.NewBufferString(s.etag), 0o644)
	}
	if s.lastMod != "" {
		atomicfile.Write(lastModPath, bytes.NewBufferString(s.lastMod), 0o644)
	}
	return nil
}

func (s *stagedFetch) discard() {
	if s.tmpPath != "" {
		os.Remove(s.tmpPath)
		s.tmpPath = ""
	}
}

// fetchWithCache downloads url into a staged file in cacheDir (leaving any
// existing cached copy intact until commit is called) or opens the cached
// copy on 304 Not Modified.
func fetchWithCache(ctx context.Context, stdout io.Writer, url, cacheDir string) (*stagedFetch, error) {
	cp := cachePath(url, cacheDir)
	etagPath := cp + ".etag"
	lastModPath := cp + ".lastmod"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// Only trust the validators if the cached body they describe exists.
	// Both are sent when known; servers use the ETag and ignore the date
	// when they get both (RFC 9110, 13.2.2), so the date only helps with
	// servers that send no ETag.
	if _, err := os.Stat(cp); err == nil {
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
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		fmt.Fprintln(stdout, "  (not modified, using cache)")
		f, err := os.Open(cp)
		if err != nil {
			return nil, err
		}
		return &stagedFetch{rc: f, notModified: true, cachePath: cp}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status: %s", resp.Status)
	}

	tmp, err := os.CreateTemp(cacheDir, "."+filepath.Base(cp)+"-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpPath)
	}
	if _, err := (readerTo{resp.Body}).WriteTo(tmp); err != nil {
		cleanup()
		return nil, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		cleanup()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return nil, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, err
	}
	var lastMod string
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if _, err := http.ParseTime(lm); err == nil {
			lastMod = lm // kept verbatim, as servers expect it back
		}
	}
	return &stagedFetch{
		rc:        tmp,
		tmpPath:   tmpPath,
		cachePath: cp,
		etag:      resp.Header.Get("ETag"),
		lastMod:   lastMod,
	}, nil
}

// rejects prints the first few rejected domains of a list, then how many
// more there were, so a list full of bad lines doesn't flood the output.
type rejects struct {
	w    io.Writer
	what string // "domain" or "allowed domain"
	n    int
}

const maxShownRejects = 10

func (r *rejects) add(domain string, err error) {
	r.n++
	if r.n <= maxShownRejects {
		fmt.Fprintf(r.w, "  Rejected %s %q: %v\n", r.what, domain, err)
	}
}

func (r *rejects) done() {
	if r.n > maxShownRejects {
		fmt.Fprintf(r.w, "  ... and %d more rejected\n", r.n-maxShownRejects)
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

func parseHosts(stdout io.Writer, b *trie.Builder, r io.Reader) (int, error) {
	return addLines(stdout, r, b.Add, "domain", "Added")
}

// addLines adds the domains of r with add, printing the first few it
// rejects. A list whose every domain is rejected is an error.
func addLines(stdout io.Writer, r io.Reader, add func(string) error, what, verb string) (int, error) {
	rej := rejects{w: stdout, what: what}
	count, err := trie.AddLines(r, add, rej.add)
	if err != nil {
		return count, fmt.Errorf("scanner error: %w", err)
	}
	rej.done()
	// Every line rejected: not a blocklist (say, an HTML page served with
	// 200), which must not replace the list's domains with none.
	if count == 0 && rej.n > 0 {
		return 0, fmt.Errorf("no valid domains (%d rejected); not a blocklist?", rej.n)
	}
	fmt.Fprintf(stdout, "  %s %d domains\n", verb, count)
	return count, nil
}

func loadExtraDomains(stdout io.Writer, b *trie.Builder, path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	return parseHosts(stdout, b, f)
}

// loadAllowDomains reads the allowlist, which uses the same line format as
// blocklists. Allowed domains win over any block, whatever the order.
func loadAllowDomains(stdout io.Writer, b *trie.Builder, path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return addLines(stdout, f, b.Allow, "allowed domain", "Allowed")
}
