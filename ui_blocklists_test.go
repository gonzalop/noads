package noads

import (
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gonzalop/noads/internal/blocklists"
)

func TestUIBlocklistsRoundTrip(t *testing.T) {
	u, h := newTestUI(t)

	got := decode[blocklistsResponse](t, do(h, http.MethodGet, "/api/blocklists", ""))
	if got.Source != "defaults" || len(got.Lists) != len(blocklists.Default) {
		t.Fatalf("without a file: %+v", got)
	}

	lists := []blocklists.List{{URL: " https://example.com/a.txt ", Name: "A"}, {URL: "https://example.com/b.txt", Disabled: true}}
	body, _ := json.Marshal(map[string]any{"lists": lists, "version": got.Version, "rebuild": true})
	w := do(h, http.MethodPut, "/api/blocklists", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	saved, err := blocklists.Load(filepath.Join(u.dir, blocklistsFile))
	if err != nil {
		t.Fatal(err)
	}
	if len(saved) != 2 || saved[0].URL != "https://example.com/a.txt" || !saved[1].Disabled {
		t.Errorf("saved = %+v", saved)
	}
	if _, err := os.Stat(filepath.Join(u.dir, rebuildFile)); err != nil {
		t.Errorf("rebuild was not requested: %v", err)
	}

	got = decode[blocklistsResponse](t, do(h, http.MethodGet, "/api/blocklists", ""))
	if got.Source != "file" || len(got.Lists) != 2 {
		t.Errorf("after save: %+v", got)
	}

	suggested := decode[[]blocklists.Suggested](t, do(h, http.MethodGet, "/api/blocklists/suggested", ""))
	if len(suggested) != len(blocklists.SuggestedLists) {
		t.Errorf("suggested count: got %d, want %d", len(suggested), len(blocklists.SuggestedLists))
	}

	// The old version is stale now.
	if w := do(h, http.MethodPut, "/api/blocklists", string(body)); w.Code != http.StatusConflict {
		t.Errorf("stale version: got %d, want 409", w.Code)
	}
	bad, _ := json.Marshal(map[string]any{"lists": []blocklists.List{{URL: "ftp://x"}}, "version": got.Version})
	if w := do(h, http.MethodPut, "/api/blocklists", string(bad)); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("ftp URL: got %d, want 422", w.Code)
	}
}

func TestUIBlocklistsFromFlags(t *testing.T) {
	u, h := newTestUI(t)
	os.WriteFile(filepath.Join(u.dir, statusFile), []byte(`{"config":"flags","lists":[{"url":"https://example.com/flag.txt"}]}`), 0644)
	got := decode[blocklistsResponse](t, do(h, http.MethodGet, "/api/blocklists", ""))
	if got.Source != "flags" || len(got.Lists) != 1 || got.Lists[0].URL != "https://example.com/flag.txt" {
		t.Errorf("got %+v", got)
	}
}

func TestUICheckBlocklist(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/list.txt":
			io.WriteString(w, "# comment\n! adblock comment\n\n0.0.0.0 a.example b.example\n||c.example^\n*.d.example\nnot a domain line\nbad..example\n")
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<!doctype html><html><body>Not here</body></html>\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	allowLocalChecks(t)
	u, h := newTestUI(t)

	check := func(url string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"url": url})
		return do(h, http.MethodPost, "/api/blocklists/check", string(body))
	}

	w := check(srv.URL + "/list.txt")
	if w.Code != http.StatusOK {
		t.Fatalf("check: %d %s", w.Code, w.Body)
	}
	r := decode[checkResult](t, w)
	if r.Domains != 4 || r.Rejected != 2 || len(r.Samples) != 2 || r.LooksLikeHTML || r.Bytes == 0 {
		t.Errorf("list: %+v", r)
	}

	r = decode[checkResult](t, check(srv.URL+"/page"))
	if !r.LooksLikeHTML || r.Domains != 0 {
		t.Errorf("html page: %+v", r)
	}

	if w := check(srv.URL + "/missing"); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "404") {
		t.Errorf("404: %d %s", w.Code, w.Body)
	}
	if w := check("ftp://example.com/x"); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("ftp: got %d", w.Code)
	}

	// Only one check at a time.
	u.checking <- struct{}{}
	if w := check(srv.URL + "/list.txt"); w.Code != http.StatusTooManyRequests {
		t.Errorf("concurrent check: got %d, want 429", w.Code)
	}
	<-u.checking
}

// A check slower than the server's WriteTimeout still gets its answer.
func TestUICheckBlocklistOutlivesWriteTimeout(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		io.WriteString(w, "a.example\n")
	}))
	defer upstream.Close()
	allowLocalChecks(t)
	_, h := newTestUI(t)
	srv := httptest.NewUnstartedServer(h)
	srv.Config.WriteTimeout = 100 * time.Millisecond
	srv.Start()
	defer srv.Close()

	body, _ := json.Marshal(map[string]string{"url": upstream.URL + "/list.txt"})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/blocklists/check", strings.NewReader(string(body)))
	req.Host = "127.0.0.1:8053"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	defer resp.Body.Close()
	var r checkResult
	if err := json.UnmarshalRead(resp.Body, &r); err != nil || resp.StatusCode != http.StatusOK || r.Domains != 1 {
		t.Errorf("check: %d %+v %v", resp.StatusCode, r, err)
	}
}

// allowLocalChecks lets checks reach the test's local servers.
func allowLocalChecks(t *testing.T) {
	orig := checkAddrAllowed
	checkAddrAllowed = func(netip.Addr) bool { return true }
	t.Cleanup(func() { checkAddrAllowed = orig })
}

// A check must not read this machine's services or cloud metadata, but
// may read lists on the LAN. The rule runs on every connection, so it also
// covers redirects and names that resolve to these addresses.
func TestUICheckBlocklistRefusesLocalAddresses(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(k, "")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secret line\n")
	}))
	defer srv.Close()
	_, h := newTestUI(t)

	urls := []string{srv.URL, "http://localhost:1/", "http://169.254.169.254/latest/meta-data/"}
	if ln, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		ln.Close()
		urls = append(urls, "http://[::1]:1/")
	}
	for _, url := range urls {
		body, _ := json.Marshal(map[string]string{"url": url})
		w := do(h, http.MethodPost, "/api/blocklists/check", string(body))
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "cannot be checked") {
			t.Errorf("%s: got %d %s, want 422 cannot be checked", url, w.Code, w.Body.String())
		}
	}

	for _, a := range []string{"192.168.1.10", "10.0.0.1", "93.184.216.34", "2001:db8::1"} {
		if !checkAddrAllowed(netip.MustParseAddr(a)) {
			t.Errorf("%s refused, want allowed", a)
		}
	}
	for _, a := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "0.0.0.0", "::"} {
		if checkAddrAllowed(netip.MustParseAddr(a)) {
			t.Errorf("%s allowed, want refused", a)
		}
	}
}
