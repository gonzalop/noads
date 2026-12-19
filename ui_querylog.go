package noads

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// --- query stats and log ---

// handleStats returns query counts over ?range= from the query log, with
// enabled false when it is off. When range is omitted it defaults to 24h (or
// the largest available range if keep is shorter); a standard range longer
// than keep clamps to the largest available range.
func (u *webUI) handleStats(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	st, hasQLog, ok := u.na.queryLogStats(rng, time.Now())
	if !hasQLog {
		writeJSON(w, http.StatusOK, statsResponse{})
		return
	}
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid range")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// handleQueryLogExclude sets the clients whose queries are not logged:
// {"clients": [lines of a client list]}; none logs every client.
func (u *webUI) handleQueryLogExclude(w http.ResponseWriter, r *http.Request) {
	if !u.na.hasQueryLog() {
		writeError(w, http.StatusConflict, "the Corefile has no querylog")
		return
	}
	var req struct {
		Clients []string `json:"clients"`
	}
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}
	var sc *clientScope
	if strings.TrimSpace(strings.Join(req.Clients, "")) != "" {
		var err error
		if sc, err = parseClients(req.Clients, false); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	if err := u.na.setQueryLogExclude(u.dir, sc); err != nil {
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	n := 0
	if sc != nil {
		n = len(sc.Clients)
	}
	log.Infof("Clients not to log set from the web UI (%d clients)", n)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleQueryLogAliases sets the client aliases:
// {"aliases": [lines of IP and alias]}; none clears them.
func (u *webUI) handleQueryLogAliases(w http.ResponseWriter, r *http.Request) {
	if !u.na.hasQueryLog() {
		writeError(w, http.StatusConflict, "the Corefile has no querylog")
		return
	}
	var req struct {
		Aliases []string `json:"aliases"`
	}
	if !decodeJSON(w, r, 32<<10, &req) {
		return
	}
	al, err := parseAliases(req.Aliases)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := u.na.setClientAliases(u.dir, al); err != nil {
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	n := 0
	if al != nil {
		n = len(al.names)
	}
	log.Infof("Client aliases set from the web UI (%d aliases)", n)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleQueryLogDelete deletes the query history. Logging goes on.
func (u *webUI) handleQueryLogDelete(w http.ResponseWriter, _ *http.Request) {
	if !u.na.hasQueryLog() {
		writeError(w, http.StatusConflict, "the Corefile has no querylog")
		return
	}
	if err := u.na.deleteQueryHistory(); err != nil {
		log.Errorf("Deleting the query history: %v", err)
		writeError(w, http.StatusInternalServerError, "not all of it was deleted: "+err.Error())
		return
	}
	log.Infof("Query history deleted from the web UI")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleQueryLog stops or restarts logging: {"minutes": n} pauses it for
// n minutes, {"off": true} stops it until it is turned on again, and {}
// turns it on. Saved in sources.json, so it survives restarts.
func (u *webUI) handleQueryLog(w http.ResponseWriter, r *http.Request) {
	if !u.na.hasQueryLog() {
		writeError(w, http.StatusConflict, "the Corefile has no querylog")
		return
	}
	var req struct {
		Minutes int  `json:"minutes"`
		Off     bool `json:"off"`
	}
	if !decodeJSON(w, r, 1024, &req) {
		return
	}
	d := time.Duration(req.Minutes) * time.Minute
	if d < 0 || d > maxPause || (req.Off && d > 0) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("minutes must be between 0 and %d, and not given with off", int(maxPause.Minutes())))
		return
	}
	var until int64
	if d > 0 {
		until = time.Now().Add(d).UnixNano()
	}
	if err := u.na.setQueryLogState(u.dir, req.Off, until); err != nil {
		writeError(w, http.StatusInternalServerError, "not saved: "+err.Error())
		return
	}
	switch {
	case req.Off:
		log.Infof("Query log turned off from the web UI")
	case d > 0:
		log.Infof("Query log paused from the web UI for %v", d)
	default:
		log.Infof("Query log turned on from the web UI")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleQueries searches the query log, newest first: ?name= (part of a
// domain), ?client= (an IP address), ?result= (blocked, forwarded, allowed
// or signal) and ?before= (the next cursor of a previous response).
func (u *webUI) handleQueries(w http.ResponseWriter, r *http.Request) {
	if !u.na.hasQueryLog() {
		writeJSON(w, http.StatusOK, searchResult{Entries: []logLine{}})
		return
	}
	p := r.URL.Query()
	q := searchQuery{
		Name:   strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Get("name")), ".")),
		Result: p.Get("result"),
		Before: p.Get("before"),
	}
	if len(q.Name) > 255 {
		writeError(w, http.StatusBadRequest, "name is too long")
		return
	}
	if c := strings.TrimSpace(p.Get("client")); c != "" {
		if ip := u.na.clientIP(c); ip != "" {
			c = ip
		}
		a, err := netip.ParseAddr(c)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is not an IP address", c))
			return
		}
		q.Client = a.Unmap().WithZone("").String()
	}
	if !searchResults[q.Result] {
		writeError(w, http.StatusBadRequest, "result must be blocked, forwarded, allowed, signal or safesearch")
		return
	}
	res, err := u.na.searchQueries(q, time.Now().Add(searchBudget))
	if errors.Is(err, errBadCursor) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if p.Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"noads-queries-%s.csv\"", time.Now().Format("2006-01-02-150405")))
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"Time", "Domain", "Type", "Client", "Alias", "Result", "Source", "Via", "DurationMs"})
		for _, e := range res.Entries {
			_ = cw.Write([]string{
				e.Time.Format(time.RFC3339Nano),
				e.Name,
				e.Type,
				e.Client,
				e.Alias,
				e.Result,
				e.Source,
				e.Via,
				strconv.FormatFloat(e.MS, 'f', 2, 64),
			})
		}
		cw.Flush()
		return
	}
	writeJSON(w, http.StatusOK, res)
}
