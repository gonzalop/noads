package blocklists

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	ok := []List{
		{URL: "https://example.com/a.txt", Name: "A"},
		{URL: "http://example.com/b", Name: strings.Repeat("é", 100)},
	}
	if err := Validate(ok); err != nil {
		t.Errorf("valid lists: %v", err)
	}
	if err := Validate(Default); err != nil {
		t.Errorf("defaults: %v", err)
	}
	bad := map[string][]List{
		"ftp":       {{URL: "ftp://example.com/a"}},
		"relative":  {{URL: "/a.txt"}},
		"no host":   {{URL: "https:///a.txt"}},
		"duplicate": {{URL: "https://example.com/a"}, {URL: "https://example.com/a"}},
		"long name": {{URL: "https://example.com/a", Name: strings.Repeat("é", 101)}},
	}
	for name, lists := range bad {
		if err := Validate(lists); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "missing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: got %v, want ErrNotExist", err)
	}

	p := filepath.Join(dir, "blocklists.json")
	os.WriteFile(p, []byte(`{"lists":[{"url":"https://example.com/a"},{"url":"https://example.com/b","disabled":true}]}`), 0644)
	lists, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := Enabled(lists); len(got) != 1 || got[0].URL != "https://example.com/a" {
		t.Errorf("Enabled = %+v", got)
	}

	os.WriteFile(p, []byte(`{"lists":[{"url":"gopher://x"}]}`), 0644)
	if _, err := Load(p); err == nil {
		t.Error("expected a validation error")
	}
	os.WriteFile(p, []byte(`not json`), 0644)
	if _, err := Load(p); err == nil {
		t.Error("expected a parse error")
	}
}

func TestNewClientNilAllowFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok\n")
	}))
	defer srv.Close()

	c := NewClient(time.Second, nil)
	resp, err := c.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected NewClient with nil allow to refuse connection")
	}
	if !strings.Contains(err.Error(), "is not allowed") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// With a proxy, the dialer only sees the proxy's address, so the target is
// checked before the request is handed to the proxy.
func TestGuardProxy(t *testing.T) {
	proxyURL, _ := url.Parse("http://192.168.1.2:3128")
	proxy := guardProxy(func(*http.Request) (*url.URL, error) { return proxyURL, nil }, AllowAddr)
	for target, wantOK := range map[string]bool{
		"http://169.254.169.254/latest/meta-data/": false,
		"http://127.0.0.1:8080/":                   false,
		"http://[::1]/":                            false,
		"http://localhost/":                        false,
		"http://93.184.216.34/list.txt":            true,
		"http://192.168.1.10/list.txt":             true,
		// Does not resolve here: left to the proxy.
		"http://lists.invalid/list.txt": true,
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		p, err := proxy(req)
		if gotOK := err == nil && p == proxyURL; gotOK != wantOK {
			t.Errorf("%s: proxy=%v err=%v, want allowed=%v", target, p, err, wantOK)
		}
	}

	// No proxy for this request: nothing to check, the dialer does it.
	direct := guardProxy(func(*http.Request) (*url.URL, error) { return nil, nil }, func(netip.Addr) bool { return false })
	if p, err := direct(httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)); p != nil || err != nil {
		t.Errorf("direct: proxy=%v err=%v, want nil, nil", p, err)
	}
}
