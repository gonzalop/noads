package noads

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gonzalop/noads/internal/blocklists"
	"github.com/gonzalop/noads/internal/trie"
)

const (
	blocklistsFile = "blocklists.json" // read by the builder's -lists

	maxCheckSize    = 50 << 20 // largest list a check downloads
	checkTimeout    = 30 * time.Second
	maxCheckSamples = 5
)

// checkAddrAllowed keeps a check, whose answer shows parts of what it
// downloaded, from reading this machine's own services or cloud metadata
// (169.254.169.254). LAN addresses are allowed: lists may be hosted there.
// Tests replace it to reach their local servers.
var checkAddrAllowed = blocklists.AllowAddr

// checkClient downloads lists for a check. Redirects stay on http(s), and
// connections only go to addresses checkAddrAllowed accepts.
var checkClient = blocklists.NewClient(checkTimeout, func(a netip.Addr) bool {
	return checkAddrAllowed(a)
})

type blocklistsResponse struct {
	Lists []blocklists.List `json:"lists"`
	// Source is "file" (blocklists.json), "flags" (the -url flags the last
	// build used) or "defaults". Saving always writes the file.
	Source  string `json:"source"`
	Version string `json:"version"`
}

func (u *webUI) handleGetBlocklists(w http.ResponseWriter, r *http.Request) {
	content, err := u.readList(blocklistsFile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := blocklistsResponse{Version: version(content)}
	switch {
	case content != "":
		var f blocklists.File
		if err := json.Unmarshal([]byte(content), &f); err != nil {
			writeError(w, http.StatusInternalServerError, blocklistsFile+": "+err.Error())
			return
		}
		resp.Lists, resp.Source = f.Lists, "file"
	default:
		resp.Lists, resp.Source = u.lastBuildLists()
	}
	if resp.Lists == nil {
		resp.Lists = []blocklists.List{}
	}
	writeJSON(w, http.StatusOK, resp)
}

// lastBuildLists returns the lists the builder used without a
// blocklists.json: its -url flags if the last build says so, else the
// defaults.
func (u *webUI) lastBuildLists() ([]blocklists.List, string) {
	var lb struct {
		Config string `json:"config"`
		Lists  []struct {
			URL string `json:"url"`
		} `json:"lists"`
	}
	data, err := os.ReadFile(filepath.Join(u.dir, statusFile))
	if err == nil && json.Unmarshal(data, &lb) == nil && lb.Config == "flags" {
		var lists []blocklists.List
		for _, l := range lb.Lists {
			lists = append(lists, blocklists.List{URL: l.URL})
		}
		return lists, "flags"
	}
	return blocklists.Default, "defaults"
}

func (u *webUI) handleSuggestedBlocklists(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, blocklists.SuggestedLists)
}

func (u *webUI) handlePutBlocklists(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Lists   []blocklists.List `json:"lists"`
		Version string            `json:"version"`
		Rebuild bool              `json:"rebuild"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	for i := range req.Lists {
		req.Lists[i].URL = strings.TrimSpace(req.Lists[i].URL)
		req.Lists[i].Name = strings.TrimSpace(req.Lists[i].Name)
	}
	if err := blocklists.Validate(req.Lists); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	data, err := json.Marshal(blocklists.File{Lists: req.Lists}, jsontext.WithIndent("  "))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	data = append(data, '\n')

	reg := u.na.reg()
	reg.mu.Lock()
	defer reg.mu.Unlock()
	current, err := u.readList(blocklistsFile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.Version != version(current) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   "the lists were changed by someone else; reload them and apply your edits again",
			"version": version(current),
		})
		return
	}
	if err := writeFileAtomic(filepath.Join(u.dir, blocklistsFile), data); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Infof("Blocklists saved from the web UI (%d lists)", len(req.Lists))
	if req.Rebuild {
		if err := u.requestRebuild(); err != nil {
			writeError(w, http.StatusInternalServerError, "saved, but requesting a rebuild failed: "+err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, blocklistsResponse{Lists: req.Lists, Source: "file", Version: version(string(data))})
}

// checkResult describes a downloaded list, so the user can tell a real
// blocklist from an error page before adding it.
type checkResult struct {
	URL           string   `json:"url"`
	Bytes         int64    `json:"bytes"`
	Domains       int      `json:"domains"`  // valid domains, duplicates included
	Rejected      int      `json:"rejected"` // lines that are not comments and give no valid domain
	Samples       []string `json:"samples"`  // a few rejected lines
	LooksLikeHTML bool     `json:"looks_like_html"`
}

func (u *webUI) handleCheckBlocklist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.UnmarshalRead(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	if err := blocklists.ValidateURL(req.URL); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	// The download may take up to checkTimeout, longer than the server's
	// WriteTimeout.
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkTimeout + 5*time.Second))
	// One check at a time: each can download up to maxCheckSize.
	select {
	case u.checking <- struct{}{}:
		defer func() { <-u.checking }()
	default:
		writeError(w, http.StatusTooManyRequests, "another list is being checked; try again in a moment")
		return
	}

	res, err := checkBlocklist(r.Context(), req.URL)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func checkBlocklist(ctx context.Context, url string) (*checkResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := checkClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %s", resp.Status)
	}

	res := &checkResult{URL: url, Samples: []string{}}
	body := &io.LimitedReader{R: resp.Body, N: maxCheckSize + 1}
	br := bufio.NewReader(body)
	if peek, _ := br.Peek(512); bytes.HasPrefix(bytes.TrimSpace(peek), []byte("<")) ||
		strings.Contains(resp.Header.Get("Content-Type"), "html") {
		res.LooksLikeHTML = true
	}
	sc := bufio.NewScanner(br)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		valid := 0
		for _, d := range trie.HostsLineDomains(line) {
			if trie.ValidDomain(d) == nil {
				valid++
			}
		}
		res.Domains += valid
		if valid == 0 {
			res.Rejected++
			if len(res.Samples) < maxCheckSamples {
				if len(line) > 120 {
					line = line[:120] + "…"
				}
				res.Samples = append(res.Samples, line)
			}
		}
	}
	res.Bytes = maxCheckSize + 1 - body.N
	if res.Bytes > maxCheckSize {
		return nil, fmt.Errorf("the list is larger than %d MB", maxCheckSize>>20)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading the list: %w", err)
	}
	return res, nil
}
