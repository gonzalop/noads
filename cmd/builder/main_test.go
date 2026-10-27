package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonzalop/noads/trie"
)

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
	if count != 4 {
		t.Errorf("expected 4 domains, got %d", count)
	}

	tr := b.Build()
	if !tr.Search("ads.example.com.") {
		t.Errorf("expected ads.example.com to be blocked")
	}
	if !tr.Search("adblock.example.com.") {
		t.Errorf("expected adblock.example.com to be blocked")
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
		rc, err := fetchWithCache(srv.URL, dir)
		if err != nil {
			t.Fatalf("fetch %d: %v", i, err)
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
	if _, err := fetchWithCache(srv.URL, t.TempDir()); err == nil {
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
	if err := writeAtomic(path, tr); err != nil {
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

	if _, err := fetchWithCache(srv.URL, t.TempDir()); err == nil {
		t.Fatal("expected timeout error for stalled download")
	}
}
