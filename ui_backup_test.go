package noads

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUIBackupAndRestore(t *testing.T) {
	u, h := newTestUI(t)
	// Write allow and a custom list.
	do(h, http.MethodPost, "/api/lists/blocked/append", `{"domain":"bad.example.com"}`)
	do(h, http.MethodPost, "/api/lists/allow/append", `{"domain":"good.example.com"}`)

	// 1. GET /api/backup.
	w := do(h, http.MethodGet, "/api/backup", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/backup: got %d, want 200", w.Code)
	}
	var b backupData
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("json decode backup: %v", err)
	}
	if b.Version != 1 {
		t.Errorf("version = %d, want 1", b.Version)
	}
	if !strings.Contains(b.Allow, "good.example.com") {
		t.Errorf("backup allow does not contain good.example.com: %q", b.Allow)
	}
	if !strings.Contains(b.Lists["blocked"], "bad.example.com") {
		t.Errorf("backup blocked does not contain bad.example.com: %q", b.Lists["blocked"])
	}

	// 2. POST /api/backup (restore).
	b.Allow += "another.good.example\n"
	body, _ := json.Marshal(b)
	w = do(h, http.MethodPost, "/api/backup", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/backup: got %d %s", w.Code, w.Body)
	}
	allowData, _ := os.ReadFile(filepath.Join(u.dir, allowFile))
	if !strings.Contains(string(allowData), "another.good.example") {
		t.Errorf("restored allow file missing domain: %q", allowData)
	}

	// 3. Invalid list line rejected.
	bad := b
	bad.Allow = "invalid..domain"
	badBody, _ := json.Marshal(bad)
	w = do(h, http.MethodPost, "/api/backup", string(badBody))
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid domain line: got %d, want 422", w.Code)
	}

	// 4. Directory traversal in list ID rejected.
	bad = b
	bad.Lists = map[string]string{"../../etc/passwd": "domain.com"}
	badBody, _ = json.Marshal(bad)
	w = do(h, http.MethodPost, "/api/backup", string(badBody))
	if w.Code != http.StatusBadRequest {
		t.Errorf("path traversal list id: got %d, want 400", w.Code)
	}
}

func TestUIBackupValidationAndStateReset(t *testing.T) {
	u, h := newTestUI(t)
	bm := "nxdomain"
	u.na.reg().blockMode.Store(&bm)
	do(h, http.MethodPost, "/api/temp-allow", `{"domain":"ads.example.com"}`)
	do(h, http.MethodPost, "/api/lists/allow/append", `{"domain":"keep.example.com"}`)
	do(h, http.MethodPost, "/api/lists/blocked/append", `{"domain":"later.example.com"}`)

	bad := []struct {
		name string
		body string
	}{
		{"traversal-id", `{"sources":{"lists":[{"id":"../../escape","name":"x"}]}}`},
		{"reserved-id-custom", `{"sources":{"lists":[{"id":"custom","name":"Custom"}]}}`},
		{"reserved-id-blocklists", `{"sources":{"lists":[{"id":"blocklists","name":"Blocklists"}]}}`},
		{"bad-blocklist-scheme", `{"blocklists":{"lists":[{"url":"file:///etc/passwd"}]}}`},
		{"bad-blocklist-json", `{"blocklists":"not-an-object"}`},
		{"bad-sources-blockmode", `{"sources":{"block_mode":"bogus"}}`},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			w := do(h, http.MethodPost, "/api/backup", tc.body)
			if w.Code < 400 || w.Code >= 500 {
				t.Fatalf("status = %d, want 4xx: %s", w.Code, w.Body.String())
			}
		})
	}

	w := do(h, http.MethodPost, "/api/backup", `{"sources":{"lists":[{"id":"blocked","name":"Blocked"}]}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("valid restore status = %d: %s", w.Code, w.Body.String())
	}
	if got := u.na.reg().blockMode.Load(); got != nil && *got != "" {
		t.Errorf("stale blockMode %q survived restore", *got)
	}
	if got := u.na.reg().tempAllow.Load(); got != nil && len(*got) > 0 {
		t.Errorf("stale tempAllow %v survived restore", *got)
	}
	if _, err := os.Stat(filepath.Join(u.dir, allowFile)); !os.IsNotExist(err) {
		t.Errorf("omitted allow.domains survived restore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(u.dir, listsDir, "blocked.domains")); !os.IsNotExist(err) {
		t.Errorf("omitted blocked.domains survived restore: %v", err)
	}
}

func TestUIBackupRestoreOutlivesTimeouts(t *testing.T) {
	_, h := newTestUI(t)
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ReadTimeout = 100 * time.Millisecond
	srv.Config.WriteTimeout = 100 * time.Millisecond
	srv.Start()
	defer srv.Close()

	pr, pw := io.Pipe()
	go func() {
		_, _ = io.WriteString(pw, `{"allow":"`)
		time.Sleep(250 * time.Millisecond)
		_, _ = io.WriteString(pw, `ok.example\n"}`)
		pw.Close()
	}()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/backup", pr)
	req.Host = "127.0.0.1:8053"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /api/backup: %v", err)
	}
	defer resp.Body.Close()
	var body struct {
		OK bool `json:"ok"`
	}
	if err := json.UnmarshalRead(resp.Body, &body); err != nil || resp.StatusCode != http.StatusOK || !body.OK {
		t.Errorf("POST /api/backup: status=%d ok=%v err=%v", resp.StatusCode, body.OK, err)
	}
}
