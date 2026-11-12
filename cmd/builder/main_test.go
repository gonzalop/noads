package main

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonzalop/noads/internal/atomicfile"
	"github.com/gonzalop/noads/internal/blocklists"
	"github.com/gonzalop/noads/internal/trie"
)

func init() {
	allowAddr = func(netip.Addr) bool { return true }
}

func TestParseHosts(t *testing.T) {
	input := `
# Comment
127.0.0.1 localhost
0.0.0.0 ads.example.com
tracker.example.com
||adblock.example.com^
`
	b := trie.NewBuilder()
	count, err := parseHosts(b, strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// "127.0.0.1 localhost" is hosts-file boilerplate, not a block.
	if count != 3 {
		t.Errorf("expected 3 domains, got %d", count)
	}

	tr := b.Build()
	if !tr.Search("ads.example.com.") {
		t.Errorf("expected ads.example.com to be blocked")
	}
	if !tr.Search("adblock.example.com.") {
		t.Errorf("expected adblock.example.com to be blocked")
	}
	if tr.Search("localhost.") {
		t.Errorf("localhost must not be blocked")
	}
}

func TestParseHostsScannerError(t *testing.T) {
	b := trie.NewBuilder()
	// Line exceeding 64KB (bufio.MaxScanTokenSize)
	longLine := "0.0.0.0 " + strings.Repeat("a", 70000) + ".com\n"
	_, err := parseHosts(b, strings.NewReader(longLine))
	if err == nil {
		t.Fatalf("expected scanner error for line exceeding 64KB, got nil")
	}
}

func TestFetchWithCache(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		io.WriteString(w, "ads.example.com\n")
	}))
	defer srv.Close()

	dir := t.TempDir()
	for i := range 2 {
		rc, notModified, err := fetchWithCache(srv.URL, dir)
		if err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
		if notModified != (i == 1) {
			t.Errorf("fetch %d: notModified = %v", i, notModified)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		if string(data) != "ads.example.com\n" {
			t.Fatalf("fetch %d: got %q", i, data)
		}
	}
	if hits != 2 {
		t.Fatalf("expected 2 requests, got %d", hits)
	}
}

func TestFetchWithCacheErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer srv.Close()
	if _, _, err := fetchWithCache(srv.URL, t.TempDir()); err == nil {
		t.Fatal("expected error for 500 response")
	}
}

func TestWriteAtomic(t *testing.T) {
	b := trie.NewBuilder()
	b.Add("ads.example.com")
	tr := b.Build()

	path := filepath.Join(t.TempDir(), "baddomains.bin")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.Write(path, tr, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0644 {
		t.Errorf("expected mode 0644, got %v", fi.Mode().Perm())
	}
	f, _ := os.Open(path)
	defer f.Close()
	got := &trie.Trie{}
	if _, err := got.ReadFrom(f); err != nil {
		t.Fatal(err)
	}
	if !got.Search("ads.example.com.") {
		t.Error("expected ads.example.com to be blocked")
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("expected temp file to be cleaned up, got %d entries", len(entries))
	}
}

func TestFetchWithCacheTimeout(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		<-stop // stall mid-body
	}))
	defer srv.Close()
	defer close(stop)

	old := httpClient.Timeout
	httpClient.Timeout = 100 * time.Millisecond
	defer func() { httpClient.Timeout = old }()

	if _, _, err := fetchWithCache(srv.URL, t.TempDir()); err == nil {
		t.Fatal("expected timeout error for stalled download")
	}
}

func TestFetchWithCacheSizeLimit(t *testing.T) {
	old := maxListBytes
	maxListBytes = 16
	defer func() { maxListBytes = old }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("0123456789abcdefX")) // 17 bytes > maxListBytes
	}))
	defer srv.Close()

	if _, _, err := fetchWithCache(srv.URL, t.TempDir()); err == nil {
		t.Fatal("expected error for response exceeding maxListBytes")
	}
}

func TestBuildWritesStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.com\n")
	}))
	defer srv.Close()

	dir := t.TempDir()
	extra := filepath.Join(dir, "extra.txt")
	if err := os.WriteFile(extra, []byte("mine.example.org\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "allow.domains"), []byte("# keep this one\ntracker.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "baddomains.bin")
	statusPath := filepath.Join(dir, "last-build.json")

	st := blocklists.BuildStatus{Started: time.Now()}
	if err := build(&st, out, extra, filepath.Join(dir, "allow.domains"), filepath.Join(dir, "cache"), urlLists(srv.URL)); err != nil {
		t.Fatalf("build: %v", err)
	}
	st.OK = true
	if err := writeStatus(statusPath, &st); err != nil {
		t.Fatalf("writeStatus: %v", err)
	}

	data, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	var got blocklists.BuildStatus
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("status is not valid JSON: %v\n%s", err, data)
	}
	if !got.OK || got.Entries != 3 || got.Allowed != 1 || got.Nodes == 0 {
		t.Errorf("unexpected status: %+v", got)
	}

	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var tr trie.Trie
	if _, err := tr.ReadFrom(f); err != nil {
		t.Fatal(err)
	}
	if !tr.Search("ads.example.com.") || tr.Search("tracker.example.com.") || !tr.Search("mine.example.org.") {
		t.Error("allowlist was not applied to the output")
	}
}

func TestBuildMissingExtraIsOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ads.example.com\n")
	}))
	defer srv.Close()

	dir := t.TempDir()
	var st blocklists.BuildStatus
	err := build(&st, filepath.Join(dir, "out.bin"), filepath.Join(dir, "nope"), filepath.Join(dir, "nope2"), filepath.Join(dir, "cache"), urlLists(srv.URL))
	if err != nil {
		t.Fatalf("missing extra file should not fail the build: %v", err)
	}
}

func TestBuildFailsOnUnreadableExtra(t *testing.T) {
	dir := t.TempDir()
	var st blocklists.BuildStatus
	// A directory cannot be read as a domains file.
	err := build(&st, filepath.Join(dir, "out.bin"), dir, filepath.Join(dir, "nope"), filepath.Join(dir, "cache"), nil)
	if err == nil {
		t.Fatal("expected an error for an unreadable extra domains file")
	}
}

func TestBuildFailsOnUnreadableAllow(t *testing.T) {
	dir := t.TempDir()
	var st blocklists.BuildStatus
	err := build(&st, filepath.Join(dir, "out.bin"), filepath.Join(dir, "nope"), dir, filepath.Join(dir, "cache"), nil)
	if err == nil {
		t.Fatal("expected an error for an unreadable allowed domains file")
	}
}

func TestBuildWithoutUserLists(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ads.example.com\n")
	}))
	defer srv.Close()

	dir := t.TempDir()
	var st blocklists.BuildStatus
	if err := build(&st, filepath.Join(dir, "out.bin"), "", "", filepath.Join(dir, "cache"), urlLists(srv.URL)); err != nil {
		t.Fatal(err)
	}
	if st.Entries != 1 || st.Allowed != 0 {
		t.Errorf("status = %+v", st)
	}
}

func urlLists(urls ...string) []blocklists.List {
	var out []blocklists.List
	for _, u := range urls {
		out = append(out, blocklists.List{URL: u})
	}
	return out
}

func TestBuildFallsBackToCache(t *testing.T) {
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		io.WriteString(w, "ads.example.com\n")
	}))
	defer srv.Close()

	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	var st blocklists.BuildStatus
	if err := build(&st, filepath.Join(dir, "out.bin"), "", "", cache, urlLists(srv.URL)); err != nil {
		t.Fatal(err)
	}
	if st.Lists[0].Status != "ok" || st.Lists[0].Entries != 1 {
		t.Errorf("first build: %+v", st.Lists)
	}

	fail = true
	st = blocklists.BuildStatus{}
	if err := build(&st, filepath.Join(dir, "out.bin"), "", "", cache, urlLists(srv.URL)); err != nil {
		t.Fatalf("a failed download with a cached copy should not fail the build: %v", err)
	}
	if r := st.Lists[0]; r.Status != "stale" || r.Entries != 1 || r.Error == "" {
		t.Errorf("stale build: %+v", r)
	}

	// No cached copy: the build fails and the list is reported.
	st = blocklists.BuildStatus{}
	if err := build(&st, filepath.Join(dir, "out.bin"), "", "", filepath.Join(dir, "empty-cache"), urlLists(srv.URL)); err == nil {
		t.Fatal("expected an error without a cached copy")
	}
	if len(st.Lists) != 1 || st.Lists[0].Status != "error" {
		t.Errorf("failed build: %+v", st.Lists)
	}
}

func TestResolveLists(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "blocklists.json")

	lists, config, err := resolveLists(file, nil)
	if err != nil || config != "defaults" || len(lists) != len(blocklists.Default) {
		t.Errorf("no file, no flags: %v %q %v", lists, config, err)
	}
	lists, config, err = resolveLists(file, []string{"https://example.com/a"})
	if err != nil || config != "flags" || len(lists) != 1 {
		t.Errorf("flags: %v %q %v", lists, config, err)
	}
	if _, _, err := resolveLists("", []string{"ftp://example.com/a"}); err == nil {
		t.Error("expected an error for an ftp URL")
	}

	os.WriteFile(file, []byte(`{"lists":[{"url":"https://example.com/b"},{"url":"https://example.com/c","disabled":true}]}`), 0644)
	lists, config, err = resolveLists(file, []string{"https://example.com/a"})
	if err != nil || config != "file" || len(lists) != 1 || lists[0].URL != "https://example.com/b" {
		t.Errorf("file wins over flags: %v %q %v", lists, config, err)
	}

	os.WriteFile(file, []byte(`broken`), 0644)
	if _, _, err := resolveLists(file, nil); err == nil {
		t.Error("expected an error for a broken file")
	}
}

func TestFetchWithCacheLastModified(t *testing.T) {
	const stamp = "Wed, 21 Oct 2026 07:28:00 GMT"
	var conditional []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conditional = append(conditional, r.Header.Get("If-Modified-Since"))
		if r.Header.Get("If-Modified-Since") == stamp {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Last-Modified", stamp) // and no ETag
		io.WriteString(w, "ads.example.com\n")
	}))
	defer srv.Close()

	dir := t.TempDir()
	for i := range 2 {
		rc, notModified, err := fetchWithCache(srv.URL, dir)
		if err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		if string(data) != "ads.example.com\n" || notModified != (i == 1) {
			t.Fatalf("fetch %d: %q notModified=%v", i, data, notModified)
		}
	}
	if len(conditional) != 2 || conditional[0] != "" || conditional[1] != stamp {
		t.Errorf("If-Modified-Since sent: %q", conditional)
	}
}

func TestFetchWithCacheSendsBothValidators(t *testing.T) {
	var gotETag, gotDate string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotETag, gotDate = r.Header.Get("If-None-Match"), r.Header.Get("If-Modified-Since")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Wed, 21 Oct 2026 07:28:00 GMT")
		io.WriteString(w, "ads.example.com\n")
	}))
	defer srv.Close()

	dir := t.TempDir()
	for range 2 {
		rc, _, err := fetchWithCache(srv.URL, dir)
		if err != nil {
			t.Fatal(err)
		}
		rc.Close()
	}
	if gotETag != `"v1"` || gotDate == "" {
		t.Errorf("second request sent If-None-Match=%q If-Modified-Since=%q", gotETag, gotDate)
	}

	// A junk date in the cache is not sent.
	os.WriteFile(cachePath(srv.URL, dir)+".lastmod", []byte("yesterday"), 0644)
	rc, _, err := fetchWithCache(srv.URL, dir)
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()
	if gotDate != "" {
		t.Errorf("sent a junk If-Modified-Since: %q", gotDate)
	}
}

// A list that downloads but does not parse must not stay cached with its
// ETag, or every later run gets "not modified" and fails the same way.
func TestBuildDropsCacheThatDoesNotParse(t *testing.T) {
	body := strings.Repeat("a", 70<<10) + "\n" // longer than the scanner's line limit
	var sentETag bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" {
			sentETag = true
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		io.WriteString(w, body)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	var st blocklists.BuildStatus
	if err := build(&st, filepath.Join(dir, "out.bin"), "", "", cache, urlLists(srv.URL)); err == nil {
		t.Fatal("expected a parse error")
	}

	body = "ads.example.com\n"
	st = blocklists.BuildStatus{}
	if err := build(&st, filepath.Join(dir, "out.bin"), "", "", cache, urlLists(srv.URL)); err != nil {
		t.Fatalf("second build: %v", err)
	}
	if sentETag {
		t.Error("the second build sent the ETag of the copy that did not parse")
	}
	if st.Lists[0].Entries != 1 {
		t.Errorf("second build: %+v", st.Lists)
	}
}

// A list that turns into an HTML page fails the build, so the old output
// keeps its domains, instead of building it with none from that list.
func TestBuildFailsOnListWithNoDomains(t *testing.T) {
	body := "ads.example.com\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body)
	}))
	defer srv.Close()

	dir := t.TempDir()
	out, cache := filepath.Join(dir, "out.bin"), filepath.Join(dir, "cache")
	var st blocklists.BuildStatus
	if err := build(&st, out, "", "", cache, urlLists(srv.URL)); err != nil {
		t.Fatalf("first build: %v", err)
	}
	before, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	body = "<!DOCTYPE html>\n<html>\n<body>Moved</body>\n</html>\n"
	st = blocklists.BuildStatus{}
	if err := build(&st, out, "", "", cache, urlLists(srv.URL)); err == nil {
		t.Fatal("expected an error for a list with no valid domains")
	}
	if st.Lists[0].Status != "error" {
		t.Errorf("status = %+v", st.Lists[0])
	}
	if after, _ := os.ReadFile(out); !bytes.Equal(before, after) {
		t.Error("the output was replaced")
	}
}

// A list of only comments is empty, not broken.
func TestParseHostsOnlyComments(t *testing.T) {
	n, err := parseHosts(trie.NewBuilder(), strings.NewReader("# nothing yet\n\n! still nothing\n"))
	if err != nil || n != 0 {
		t.Fatalf("got %d, %v", n, err)
	}
}

// Changed is when the list's content last changed: a download with the
// same content, or a "not modified", keeps it; new content moves it.
func TestBuildReportsWhenListChanged(t *testing.T) {
	body, etag := "ads.example.com\n", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if etag != "" && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		io.WriteString(w, body)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	run := func() blocklists.ListResult {
		t.Helper()
		var st blocklists.BuildStatus
		if err := build(&st, filepath.Join(dir, "out.bin"), "", "", cache, urlLists(srv.URL)); err != nil {
			t.Fatal(err)
		}
		return st.Lists[0]
	}
	start := time.Now().Add(-time.Second)
	if r := run(); r.Changed.Before(start) {
		t.Fatalf("first download: changed = %v", r.Changed)
	}
	// Pretend it was downloaded two days ago.
	old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(cachePath(srv.URL, cache), time.Time{}, old); err != nil {
		t.Fatal(err)
	}
	if r := run(); r.Status != "ok" || !r.Changed.Equal(old) {
		t.Errorf("same content: %+v, want changed = %v", r, old)
	}

	body, etag = "ads.example.com\nmore.example.com\n", `"v2"`
	r := run()
	if r.Changed.Before(start) {
		t.Errorf("new content: changed = %v", r.Changed)
	}
	if r = run(); r.Status != "not_modified" || r.Changed.Before(start) || r.Entries != 2 {
		t.Errorf("not modified: %+v", r)
	}
}

func TestCachePathDistinct(t *testing.T) {
	for _, tc := range [][2]string{
		{"https://h/a/b.txt", "https://h/a_b.txt"},
		{"https://h:1/x", "https://h_1/x"},
	} {
		if cachePath(tc[0], "d") == cachePath(tc[1], "d") {
			t.Errorf("%q and %q share a cache file", tc[0], tc[1])
		}
	}
}

func TestBuildDropsUnparseableStaleCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	os.MkdirAll(cache, 0755)
	// A line longer than the scanner's buffer makes the copy unparseable.
	p := cachePath(srv.URL, cache)
	os.WriteFile(p, []byte(strings.Repeat("a", 70*1024)+"\n"), 0644)
	os.WriteFile(p+".etag", []byte(`"x"`), 0644)

	var st blocklists.BuildStatus
	if err := build(&st, filepath.Join(dir, "out.bin"), "", "", cache, urlLists(srv.URL)); err == nil {
		t.Fatal("expected an error for an unparseable cached copy")
	}
	if len(st.Lists) != 1 || st.Lists[0].Status != "error" {
		t.Errorf("status = %+v", st.Lists)
	}
	for _, f := range []string{p, p + ".etag"} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s still exists", f)
		}
	}
}

func TestFetchWithCacheBlocksPrivateAndRedirectSSRF(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "0.0.0.0 leaked.internal\n")
	}))
	defer internal.Close()

	redirLoopback := httptest.NewServer(http.RedirectHandler(internal.URL, http.StatusFound))
	defer redirLoopback.Close()

	redirFTP := httptest.NewServer(http.RedirectHandler("ftp://example.com/list.txt", http.StatusFound))
	defer redirFTP.Close()

	orig := allowAddr
	t.Cleanup(func() { allowAddr = orig })

	// 1. Direct loopback and link-local/metadata addresses are blocked by blocklists.AllowAddr.
	allowAddr = blocklists.AllowAddr
	if rc, _, err := fetchWithCache(internal.URL, t.TempDir()); err == nil {
		rc.Close()
		t.Fatal("expected direct loopback fetch to be blocked")
	}
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", false},
		{"::1", false},
		{"::ffff:127.0.0.1", false},
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"0.0.0.0", false},
		{"::", false},
		{"224.0.0.1", false},
		{"93.184.216.34", true},
		{"2606:4700:4700::1111", true},
	} {
		if got := blocklists.AllowAddr(netip.MustParseAddr(tc.ip).Unmap()); got != tc.want {
			t.Errorf("AllowAddr(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}

	// 2. 302 redirect from an allowed public hop to loopback is blocked on the second hop.
	first := true
	allowAddr = func(a netip.Addr) bool {
		if first {
			first = false
			return true
		}
		return blocklists.AllowAddr(a)
	}
	if rc, _, err := fetchWithCache(redirLoopback.URL, t.TempDir()); err == nil {
		rc.Close()
		t.Fatal("expected 302 redirect to loopback to be blocked")
	}

	// 3. 302 redirect to disallowed scheme is blocked by CheckRedirect.
	allowAddr = func(netip.Addr) bool { return true }
	if rc, _, err := fetchWithCache(redirFTP.URL, t.TempDir()); err == nil {
		rc.Close()
		t.Fatal("expected 302 redirect to ftp:// to be blocked")
	}
}
