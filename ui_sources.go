package noads

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gonzalop/noads/internal/trie"
	"github.com/miekg/dns"
)

const maxListSize = 1 << 20 // largest list file the UI accepts

// --- named lists and allow.domains ---

type listResponse struct {
	Content string `json:"content"`
	Version string `json:"version"`
}

type listRequest struct {
	Content string `json:"content"`
	// Version is the one returned by the last GET. A save is rejected if
	// the file changed since, so concurrent edits are not lost.
	Version string `json:"version"`
}

type lineError struct {
	Line  int    `json:"line"`
	Text  string `json:"text"`
	Error string `json:"error"`
}

func (u *webUI) readList(file string) (string, error) {
	data, err := os.ReadFile(filepath.Join(u.dir, file))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(data), err
}

// listTrie builds a trie from one list, to answer whether it covers a name.
// Builder.Add gives exact and "*." entries the same meaning in both lists.
func (u *webUI) listTrie(file string) (*trie.Trie, error) {
	content, err := u.readList(file)
	if err != nil {
		return nil, err
	}
	// Read like CoreDNS reads it, so a file it cannot load is not
	// reported as covering the name.
	b := trie.NewBuilder()
	if _, err := trie.AddLines(strings.NewReader(content), b.Add, nil); err != nil {
		return nil, err
	}
	return b.Build(), nil
}

// listFile returns the file, relative to the blocklist directory, of the
// editable list named in the URL: "allow" or a named list's id.
func (u *webUI) listFile(w http.ResponseWriter, r *http.Request) (string, bool) {
	file, ok := u.na.editableListFile(r.PathValue("list"))
	if !ok {
		writeError(w, http.StatusNotFound, "unknown list")
		return "", false
	}
	return file, true
}

func (u *webUI) handleGetList(w http.ResponseWriter, r *http.Request) {
	file, ok := u.listFile(w, r)
	if !ok {
		return
	}
	content, err := u.readList(file)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Content: content, Version: version(content)})
}

func (u *webUI) handlePutList(w http.ResponseWriter, r *http.Request) {
	file, ok := u.listFile(w, r)
	if !ok {
		return
	}
	var req listRequest
	if !decodeJSON(w, r, maxListSize+4096, &req) {
		return
	}
	content := strings.ReplaceAll(req.Content, "\r\n", "\n")
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if len(content) > maxListSize {
		writeError(w, http.StatusRequestEntityTooLarge, "file too large")
		return
	}
	if file == customHostsFile {
		if errs := validateCustomHosts(content); len(errs) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "some lines are not valid", "lines": errs})
			return
		}
	} else if errs := validateList(content); len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "some lines are not valid", "lines": errs})
		return
	}

	u.na.withLock(func() {
		if _, ok := u.listFile(w, r); !ok { // deleted while the body was read
			return
		}
		current, err := u.readList(file)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if req.Version != version(current) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":   "the file was changed by someone else; reload it and apply your edits again",
				"version": version(current),
			})
			return
		}
		path := filepath.Join(u.dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := writeFileAtomic(path, []byte(content)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if file == customHostsFile {
			if err := u.na.loadCustomHosts(u.dir); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, listResponse{Content: content, Version: version(content)})
	})
}

func (u *webUI) handleAppendList(w http.ResponseWriter, r *http.Request) {
	file, ok := u.listFile(w, r)
	if !ok {
		return
	}
	if file == customHostsFile {
		writeError(w, http.StatusBadRequest, "cannot append a bare domain to custom hosts")
		return
	}
	var req struct {
		Domain string `json:"domain"`
	}
	if !decodeJSON(w, r, 1024, &req) {
		return
	}
	domain := strings.TrimSpace(req.Domain)
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		writeError(w, http.StatusUnprocessableEntity, "empty domain")
		return
	}
	if errs := validateList(domain); len(errs) > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": errs[0].Error})
		return
	}

	u.na.withLock(func() {
		if _, ok := u.listFile(w, r); !ok {
			return
		}
		current, err := u.readList(file)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		lines := strings.Split(current, "\n")
		for _, l := range lines {
			for _, d := range trie.HostsLineDomains(l) {
				if strings.EqualFold(d, domain) {
					writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already_present": true})
					return
				}
			}
		}

		newContent := current
		if newContent != "" && !strings.HasSuffix(newContent, "\n") {
			newContent += "\n"
		}
		newContent += domain + "\n"
		if len(newContent) > maxListSize {
			writeError(w, http.StatusRequestEntityTooLarge, "file too large")
			return
		}

		path := filepath.Join(u.dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := writeFileAtomic(path, []byte(newContent)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already_present": false, "version": version(newContent)})
	})
}

// validateList checks a list with the rules the builder uses, and also
// flags lines the builder would silently skip.
func validateList(content string) []lineError {
	var errs []lineError
	b := trie.NewBuilder()
	sc := bufio.NewScanner(strings.NewReader(content))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		t := strings.TrimSpace(line)
		domains := trie.HostsLineDomains(t)
		if len(domains) == 0 && t != "" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, "!") {
			errs = append(errs, lineError{n, line, "not a domain or hosts-file line"})
		}
		for _, d := range domains {
			if err := b.Add(d); err != nil {
				errs = append(errs, lineError{n, line, err.Error()})
			}
		}
		if len(errs) >= 50 {
			break
		}
	}
	if err := sc.Err(); err != nil {
		errs = append(errs, lineError{0, "", err.Error()})
	}
	return errs
}

// --- pause, on/off and named lists ---

// handlePause pauses one source, or with no source every source that
// blocks. Zero minutes resumes; with no source it resumes all of them,
// including sources paused until resumed (disabled), as the web UI shows
// those as paused too. Pauses are saved, so they survive restarts.
func (u *webUI) handlePause(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int    `json:"minutes"`
		Source  string `json:"source"`
	}
	if !decodeJSON(w, r, 1024, &req) {
		return
	}
	d := time.Duration(req.Minutes) * time.Minute
	if d < 0 || d > maxPause {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("minutes must be between 0 and %d", int(maxPause.Minutes())))
		return
	}
	if err := u.na.pauseSources(u.dir, req.Source, d); err != nil {
		if errors.Is(err, errUnknownSource) {
			writeError(w, http.StatusBadRequest, "unknown source")
			return
		}
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (u *webUI) handleTempAllow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain  string `json:"domain"`
		Minutes int    `json:"minutes"`
	}
	if !decodeJSON(w, r, 1024, &req) {
		return
	}
	domain := strings.TrimSpace(req.Domain)
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		writeError(w, http.StatusUnprocessableEntity, "empty domain")
		return
	}
	if req.Minutes < 0 || req.Minutes > 24*60 {
		writeError(w, http.StatusBadRequest, "minutes must be between 0 and 1440")
		return
	}
	var until time.Time
	if req.Minutes > 0 {
		until = time.Now().Add(time.Duration(req.Minutes) * time.Minute)
	}

	if err := u.na.setTempAllow(u.dir, domain, until); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleCreateSource adds a named block list.
func (u *webUI) handleCreateSource(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !decodeJSON(w, r, 1024, &req) {
		return
	}
	s, err := u.na.createList(u.dir, req.Name)
	if err != nil {
		var nameErr listNameError
		if errors.As(err, &nameErr) {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	log.Infof("List %q created from the web UI", s.Name())
	writeJSON(w, http.StatusOK, s.info())
}

// handleSource turns a source on or off and, for named lists, renames it.
// On/off is saved, so it survives restarts.
func (u *webUI) handleSource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("source")
	if u.na.sourceByID(id) == nil {
		writeError(w, http.StatusNotFound, "unknown source")
		return
	}
	var req struct {
		Enabled *bool   `json:"enabled"`
		Name    *string `json:"name"`
	}
	if !decodeJSON(w, r, 1024, &req) {
		return
	}
	if req.Enabled == nil && req.Name == nil {
		writeError(w, http.StatusBadRequest, `invalid request: want {"enabled": true|false} and/or {"name": "..."}`)
		return
	}
	s, err := u.na.updateSource(u.dir, id, req.Name, req.Enabled)
	if err != nil {
		var nameErr listNameError
		switch {
		case errors.Is(err, errUnknownSource):
			writeError(w, http.StatusNotFound, "unknown source")
		case errors.Is(err, errNotNamedList):
			writeError(w, http.StatusBadRequest, err.Error())
		case errors.As(err, &nameErr):
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, s.info())
}

// handleSchedule sets the windows when a source is active; none means
// always.
func (u *webUI) handleSchedule(w http.ResponseWriter, r *http.Request) {
	s := u.na.sourceByID(r.PathValue("source"))
	if s == nil {
		writeError(w, http.StatusNotFound, "unknown source")
		return
	}
	var req struct {
		Windows []window `json:"windows"`
	}
	if !decodeJSON(w, r, 8<<10, &req) {
		return
	}
	if err := u.na.setSchedule(u.dir, s, req.Windows); err != nil {
		var schedErr scheduleError
		switch {
		case errors.Is(err, errUnknownSource):
			writeError(w, http.StatusNotFound, "unknown source")
		case errors.As(err, &schedErr):
			writeError(w, http.StatusUnprocessableEntity, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		}
		return
	}
	log.Infof("Schedule of %q set from the web UI (%d windows)", s.Name(), len(req.Windows))
	writeJSON(w, http.StatusOK, s.info())
}

// handleClients sets the clients a source applies to. No clients means
// every client.
func (u *webUI) handleClients(w http.ResponseWriter, r *http.Request) {
	s := u.na.sourceByID(r.PathValue("source"))
	if s == nil {
		writeError(w, http.StatusNotFound, "unknown source")
		return
	}
	var req struct {
		Except  bool     `json:"except"`
		Clients []string `json:"clients"`
	}
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}
	var sc *clientScope
	if strings.TrimSpace(strings.Join(req.Clients, "")) != "" {
		var err error
		if sc, err = parseClients(req.Clients, req.Except); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	if err := u.na.setClients(u.dir, s, sc); err != nil {
		if errors.Is(err, errUnknownSource) {
			writeError(w, http.StatusNotFound, "unknown source")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	n := 0
	if sc != nil {
		n = len(sc.Clients)
	}
	log.Infof("Clients of %q set from the web UI (%d clients)", s.Name(), n)
	writeJSON(w, http.StatusOK, s.info())
}

// handleDeleteSource deletes a named list and its file.
func (u *webUI) handleDeleteSource(w http.ResponseWriter, r *http.Request) {
	s := u.na.sourceByID(r.PathValue("source"))
	if s == nil || !s.isNamedList() {
		writeError(w, http.StatusNotFound, "unknown list")
		return
	}
	if err := u.na.deleteList(u.dir, s); err != nil {
		if errors.Is(err, errUnknownSource) {
			writeError(w, http.StatusNotFound, "unknown source")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Infof("List %q deleted from the web UI", s.Name())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (u *webUI) handleSafeSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeJSON(w, r, 1024, &req) {
		return
	}
	if err := u.na.setSafeSearch(u.dir, req.Enabled); err != nil {
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	log.Infof("SafeSearch set to %v from the web UI", req.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (u *webUI) handleRebind(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeJSON(w, r, 1024, &req) {
		return
	}
	if err := u.na.setRebindProtect(u.dir, req.Enabled); err != nil {
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	log.Infof("DNS rebinding protection set to %v from the web UI", req.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (u *webUI) handleBlockMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if !decodeJSON(w, r, 1024, &req) {
		return
	}
	mode := strings.ToLower(req.Mode)
	if mode != "zero" && mode != "nxdomain" && mode != "nodata" && mode != "default" {
		writeError(w, http.StatusBadRequest, "mode must be zero, nxdomain, or nodata")
		return
	}
	if mode == "default" {
		mode = "zero"
	}
	if err := u.na.setBlockMode(u.dir, mode); err != nil {
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	log.Infof("Block mode set to %q from the web UI", mode)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": mode})
}

// --- check ---

type checkResponse struct {
	Domain  string `json:"domain"`
	Blocked bool   `json:"blocked"`
	// By is the id of the source that blocks it.
	By string `json:"by,omitempty"`
	// Loaded says, by source id, which loaded source covers the name,
	// whether or not that source is on. Saved says the same for the list
	// files, which CoreDNS loads on its next reload check.
	Loaded map[string]bool `json:"loaded"`
	Saved  map[string]bool `json:"saved"`
	// Client is the client checked for, empty for one that no client
	// scope names. Applies says, by source id, whether the source's
	// client scope covers it.
	Client  string          `json:"client,omitempty"`
	Applies map[string]bool `json:"applies"`
}

func (u *webUI) handleCheck(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	name = strings.TrimSuffix(name, ".")
	if _, ok := dns.IsDomainName(name); !ok || name == "" {
		writeError(w, http.StatusBadRequest, "not a valid domain name")
		return
	}
	var client netip.Addr
	if c := strings.TrimSpace(r.URL.Query().Get("client")); c != "" {
		p, err := parseClient(c)
		if err != nil || !p.IsSingleIP() {
			writeError(w, http.StatusBadRequest, "the client is not an IP address")
			return
		}
		client = p.Addr()
	}
	fqdn := dns.Fqdn(name)
	byID, applies, loaded, savedFiles := u.na.inspectDomain(fqdn, client)
	resp := checkResponse{Domain: name, Loaded: loaded, Saved: map[string]bool{}, Applies: applies}
	if client.IsValid() {
		resp.Client = client.String()
	}
	if byID != "" {
		resp.Blocked, resp.By = true, byID
	}
	for id, rel := range savedFiles {
		if tr, err := u.listTrie(rel); err == nil {
			resp.Saved[id] = tr.Search(fqdn)
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- recently blocked ---

// handleRecent returns the blocked queries newer than ?after= (an id from a
// previous response), newest first, so the page can add only new rows.
// LastID is the newest id. Instance changes when CoreDNS restarts or
// reloads its Corefile (ids start over) and ClearID when the list is
// cleared; either means the page should start over.
func (u *webUI) handleRecent(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	entries, last, cleared, size := u.na.recentBlocks(after)
	notes := u.na.clientNotes()
	for i := range entries {
		entries[i].Note = notes[entries[i].Client]
		entries[i].Alias = u.na.resolveClientName(entries[i].Client)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"instance":      strconv.FormatInt(u.startedAt.UnixNano(), 10),
		"last_id":       last,
		"clear_id":      cleared,
		"size":          size,
		"entries":       entries,
		"total_blocked": u.na.totalBlocked(),
	})
}

// handleClearRecent empties the recently blocked list for every viewer.
func (u *webUI) handleClearRecent(w http.ResponseWriter, r *http.Request) {
	u.na.clearRecent()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
