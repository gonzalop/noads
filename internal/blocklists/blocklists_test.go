package blocklists

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
