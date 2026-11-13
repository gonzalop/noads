package noads

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gonzalop/noads/internal/blocklists"
)

// --- backup & restore ---

type backupData struct {
	Version    int               `json:"version"`
	Timestamp  time.Time         `json:"timestamp"`
	Sources    jsontext.Value    `json:"sources,omitempty"`
	Blocklists jsontext.Value    `json:"blocklists,omitempty"`
	Allow      string            `json:"allow,omitempty"`
	Custom     string            `json:"custom,omitempty"`
	Lists      map[string]string `json:"lists,omitempty"`
}

func (u *webUI) handleGetBackup(w http.ResponseWriter, _ *http.Request) {
	b := u.na.collectBackup(u.dir)
	data, err := json.Marshal(b)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"noads-backup-%s.json\"", time.Now().Format("2006-01-02-150405")))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

const backupUploadTimeout = 60 * time.Second

func (u *webUI) handlePostBackup(w http.ResponseWriter, r *http.Request) {
	// A multi-megabyte restore over a slow link may outlast the 10s ReadTimeout
	// and WriteTimeout (which starts when headers arrive).
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(backupUploadTimeout)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline.Add(5 * time.Second))
	var b backupData
	if !decodeJSON(w, r, 10<<20, &b) {
		return
	}
	if b.Allow != "" {
		if errs := validateList(b.Allow); len(errs) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "allowlist contains invalid lines"})
			return
		}
	}
	if b.Custom != "" {
		if errs := validateCustomHosts(b.Custom); len(errs) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "custom hosts contains invalid lines"})
			return
		}
	}
	for id, content := range b.Lists {
		if !isSafeListID(id) {
			writeError(w, http.StatusBadRequest, "invalid list id: "+id)
			return
		}
		if errs := validateList(content); len(errs) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": fmt.Sprintf("list %s contains invalid lines", id)})
			return
		}
	}
	if len(b.Blocklists) > 0 {
		var bf blocklists.File
		if err := json.Unmarshal(b.Blocklists, &bf); err != nil {
			writeError(w, http.StatusBadRequest, "invalid blocklists JSON: "+err.Error())
			return
		}
		if err := blocklists.Validate(bf.Lists); err != nil {
			writeError(w, http.StatusUnprocessableEntity, "invalid blocklists: "+err.Error())
			return
		}
	}
	if len(b.Sources) > 0 {
		var s settings
		if err := json.Unmarshal(b.Sources, &s); err != nil {
			writeError(w, http.StatusBadRequest, "invalid sources JSON: "+err.Error())
			return
		}
		if s.Lists != nil {
			for _, l := range *s.Lists {
				if !isSafeListID(l.ID) {
					writeError(w, http.StatusBadRequest, "invalid list id in sources: "+l.ID)
					return
				}
			}
		}
		if s.BlockMode != "" && s.BlockMode != "zero" && s.BlockMode != "nxdomain" && s.BlockMode != "nodata" && s.BlockMode != "default" {
			writeError(w, http.StatusBadRequest, "invalid block_mode in sources: "+s.BlockMode)
			return
		}
	}

	err := u.na.restoreBackup(u.dir, func() error {
		if b.Allow != "" {
			if err := writeFileAtomic(filepath.Join(u.dir, allowFile), []byte(b.Allow)); err != nil {
				return err
			}
		} else {
			_ = os.Remove(filepath.Join(u.dir, allowFile))
		}
		if b.Custom != "" {
			if err := writeFileAtomic(filepath.Join(u.dir, customHostsFile), []byte(b.Custom)); err != nil {
				return err
			}
		} else {
			_ = os.Remove(filepath.Join(u.dir, customHostsFile))
		}
		if entries, err := os.ReadDir(filepath.Join(u.dir, listsDir)); err == nil {
			for _, e := range entries {
				if id, ok := strings.CutSuffix(e.Name(), ".domains"); ok && !e.IsDir() {
					if _, keep := b.Lists[id]; !keep {
						_ = os.Remove(filepath.Join(u.dir, listsDir, e.Name()))
					}
				}
			}
		}
		if len(b.Lists) > 0 {
			if err := os.MkdirAll(filepath.Join(u.dir, listsDir), 0755); err != nil {
				return err
			}
			for id, content := range b.Lists {
				if err := writeFileAtomic(filepath.Join(u.dir, listsDir, id+".domains"), []byte(content)); err != nil {
					return err
				}
			}
		}
		if len(b.Blocklists) > 0 {
			if err := writeFileAtomic(filepath.Join(u.dir, blocklistsFile), b.Blocklists); err != nil {
				return err
			}
		} else {
			_ = os.Remove(filepath.Join(u.dir, blocklistsFile))
		}
		if len(b.Sources) > 0 {
			if err := writeFileAtomic(filepath.Join(u.dir, settingsFile), b.Sources); err != nil {
				return err
			}
		} else {
			_ = os.Remove(filepath.Join(u.dir, settingsFile))
		}
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
