package noads

import (
	"encoding/json/v2"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// at returns a local time on the week of 2026-11-02, a Monday.
func at(day time.Weekday, hhmm string) time.Time {
	m, err := clockMinutes(hhmm)
	if err != nil {
		panic(err)
	}
	monday := time.Date(2026, 11, 2, 0, 0, 0, 0, time.Local)
	return monday.AddDate(0, 0, (int(day)+6)%7).Add(time.Duration(m) * time.Minute)
}

func mustSchedule(t *testing.T, ws ...window) []window {
	t.Helper()
	ws, err := validateSchedule(ws)
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

var weekdays = []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday}

func TestScheduleWindows(t *testing.T) {
	work := mustSchedule(t, window{Days: weekdays, From: "09:00", To: "17:00"})
	night := mustSchedule(t, window{Days: []time.Weekday{time.Friday, time.Saturday}, From: "21:00", To: "07:00"})
	allDay := mustSchedule(t, window{Days: []time.Weekday{time.Sunday}, From: "00:00", To: "00:00"})

	tests := []struct {
		name string
		ws   []window
		t    time.Time
		want bool
	}{
		{"no schedule", nil, at(time.Sunday, "03:00"), true},
		{"work start", work, at(time.Monday, "09:00"), true},
		{"work end is exclusive", work, at(time.Monday, "17:00"), false},
		{"before work", work, at(time.Monday, "08:59"), false},
		{"weekend", work, at(time.Saturday, "12:00"), false},
		{"friday night", night, at(time.Friday, "23:30"), true},
		{"after midnight belongs to friday", night, at(time.Saturday, "06:59"), true},
		{"saturday morning end", night, at(time.Saturday, "07:00"), false},
		{"sunday early from saturday night", night, at(time.Sunday, "02:00"), true},
		{"thursday night", night, at(time.Thursday, "23:00"), false},
		{"friday early morning", night, at(time.Friday, "02:00"), false},
		{"whole sunday", allDay, at(time.Sunday, "23:59"), true},
		{"not monday", allDay, at(time.Monday, "00:00"), false},
	}
	for _, tt := range tests {
		if got := scheduledOn(tt.ws, tt.t); got != tt.want {
			t.Errorf("%s: scheduledOn(%v) = %v, want %v", tt.name, tt.t.Format("Mon 15:04"), got, tt.want)
		}
	}
}

func TestNextChange(t *testing.T) {
	work := mustSchedule(t, window{Days: weekdays, From: "09:00", To: "17:00"})
	if got := nextChange(work, at(time.Monday, "08:30")); !got.Equal(at(time.Monday, "09:00")) {
		t.Errorf("before work: %v", got)
	}
	if got := nextChange(work, at(time.Friday, "16:59")); !got.Equal(at(time.Friday, "17:00")) {
		t.Errorf("end of friday: %v", got)
	}
	if got := nextChange(work, at(time.Friday, "18:00")); !got.Equal(at(time.Monday, "09:00").AddDate(0, 0, 7)) {
		t.Errorf("weekend: %v", got)
	}
	always := mustSchedule(t, window{Days: []time.Weekday{0, 1, 2, 3, 4, 5, 6}, From: "00:00", To: "00:00"})
	if got := nextChange(always, at(time.Monday, "12:00")); !got.IsZero() {
		t.Errorf("always on: %v", got)
	}
	if got := nextChange(nil, at(time.Monday, "12:00")); !got.IsZero() {
		t.Errorf("no schedule: %v", got)
	}
}

// nextChangeByMinute is the plain definition of nextChange: try every
// minute for a week and a day.
func nextChangeByMinute(ws []window, t time.Time) time.Time {
	if len(ws) == 0 {
		return time.Time{}
	}
	now := scheduledOn(ws, t)
	m := t.Truncate(time.Minute)
	for range 8 * 24 * 60 {
		m = m.Add(time.Minute)
		if scheduledOn(ws, m) != now {
			return m
		}
	}
	return time.Time{}
}

// nextChange must agree with trying every minute, also across daylight
// saving changes, where the clock skips or repeats an hour.
func TestNextChangeMatchesByMinute(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip(err)
	}
	schedules := [][]window{
		mustSchedule(t, window{Days: weekdays, From: "09:00", To: "17:00"}),
		mustSchedule(t, window{Days: []time.Weekday{time.Saturday, time.Sunday}, From: "02:30", To: "01:30"}),
		mustSchedule(t, window{Days: []time.Weekday{time.Sunday}, From: "01:15", To: "02:45"},
			window{Days: []time.Weekday{time.Monday}, From: "00:00", To: "00:00"}),
		mustSchedule(t, window{Days: []time.Weekday{time.Wednesday}, From: "23:59", To: "00:01"}),
	}
	// Around the 2026 changes in New York: 8 March (02:00 → 03:00) and
	// 1 November (02:00 → 01:00), plus an ordinary week.
	starts := []time.Time{
		time.Date(2026, 3, 6, 0, 0, 0, 0, ny),
		time.Date(2026, 10, 30, 0, 0, 0, 0, ny),
		time.Date(2026, 6, 1, 0, 0, 0, 0, ny),
	}
	for si, ws := range schedules {
		for _, start := range starts {
			for m := 0; m < 4*24*60; m += 37 {
				from := start.Add(time.Duration(m) * time.Minute)
				got, want := nextChange(ws, from), nextChangeByMinute(ws, from)
				if !got.Equal(want) {
					t.Fatalf("schedule %d at %v: got %v, want %v", si, from, got, want)
				}
			}
		}
	}
}

func BenchmarkNextChange(b *testing.B) {
	ws, _ := validateSchedule([]window{{Days: []time.Weekday{time.Monday}, From: "09:00", To: "09:01"}})
	t := at(time.Monday, "09:05")
	for b.Loop() {
		nextChange(ws, t)
	}
}

// If the schedule can't be saved, setSchedule keeps the old one, so memory
// and sources.json agree.
func TestSetScheduleSaveFailureKeepsOld(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	social, err := na.createList(dir, "Social Media")
	if err != nil {
		t.Fatal(err)
	}
	old := []window{{Days: weekdays, From: "09:00", To: "17:00"}}
	if err := na.setSchedule(dir, social, old); err != nil {
		t.Fatal(err)
	}

	missing := filepath.Join(dir, "missing") // saving there fails
	err = na.setSchedule(missing, social, []window{{Days: []time.Weekday{time.Sunday}, From: "10:00", To: "11:00"}})
	if err == nil || !strings.Contains(err.Error(), "not saved") {
		t.Fatalf("err = %v, want a \"not saved\" error", err)
	}
	if got := social.schedule(); len(got) != 1 || got[0].From != "09:00" || got[0].To != "17:00" {
		t.Errorf("schedule after a failed save = %+v, want the old one", got)
	}
}

func TestValidateSchedule(t *testing.T) {
	bad := map[string][]window{
		"no days":     {{From: "09:00", To: "10:00"}},
		"bad day":     {{Days: []time.Weekday{7}, From: "09:00", To: "10:00"}},
		"bad from":    {{Days: weekdays, From: "9:00", To: "10:00"}},
		"bad hour":    {{Days: weekdays, From: "24:00", To: "10:00"}},
		"bad minutes": {{Days: weekdays, From: "09:60", To: "10:00"}},
		"letters":     {{Days: weekdays, From: "ab:cd", To: "10:00"}},
		"too many":    make([]window, maxWindows+1),
	}
	for name, ws := range bad {
		if _, err := validateSchedule(ws); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	ws, err := validateSchedule([]window{{Days: []time.Weekday{5, 1, 5}, From: "09:00", To: "10:00"}})
	if err != nil || len(ws[0].Days) != 2 || ws[0].Days[0] != 1 {
		t.Errorf("days not sorted and deduplicated: %+v %v", ws, err)
	}
}

func TestScheduleBlocksAndPersists(t *testing.T) {
	dir := t.TempDir()
	na := newTestNoAds(t, dir)
	social, err := na.createList(dir, "Social Media")
	if err != nil {
		t.Fatal(err)
	}
	writeList(t, dir, social, "*.social.example\n")
	na.FromDir(dir)

	// Active only on Fridays and Saturdays from 21:00 to 07:00.
	night := []window{{Days: []time.Weekday{time.Friday, time.Saturday}, From: "21:00", To: "07:00"}}
	if err := na.setSchedule(dir, social, night); err != nil {
		t.Fatal(err)
	}
	na.updateSchedules(at(time.Monday, "12:00"))
	if na.isBlocked("www.social.example.") {
		t.Error("blocked outside its schedule")
	}
	na.updateSchedules(at(time.Friday, "22:00"))
	if !na.isBlocked("www.social.example.") {
		t.Error("not blocked inside its schedule")
	}

	fresh := newTestNoAds(t, dir)
	got := fresh.src.get("social-media").schedule()
	if len(got) != 1 || got[0].From != "21:00" || got[0].days == 0 {
		t.Errorf("schedule not restored: %+v", got)
	}

	if err := na.setSchedule(dir, social, nil); err != nil {
		t.Fatal(err)
	}
	if !social.active() || social.schedule() != nil && len(social.schedule()) != 0 {
		t.Error("clearing the schedule did not make the list always active")
	}
	if err := na.setSchedule(dir, social, []window{{From: "x"}}); err == nil {
		t.Error("expected a validation error")
	}
}

func TestUISchedule(t *testing.T) {
	_, h := newTestUI(t)
	body, _ := json.Marshal(map[string]any{"windows": []window{{Days: weekdays, From: "09:00", To: "17:00"}}})
	w := do(h, http.MethodPut, "/api/sources/allow/schedule", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("set: %d %s", w.Code, w.Body)
	}
	info := decode[sourceInfo](t, w)
	if len(info.Schedule) != 1 || info.NextChange == nil {
		t.Errorf("response: %+v", info)
	}
	st := decode[statusResponse](t, do(h, http.MethodGet, "/api/status", ""))
	if st.Clock == "" || st.Zone == "" || len(srcInfo(st, "allow").Schedule) != 1 {
		t.Errorf("status: clock %q zone %q allow %+v", st.Clock, st.Zone, srcInfo(st, "allow"))
	}
	if w := do(h, http.MethodPut, "/api/sources/allow/schedule", `{"windows":[{"days":[1],"from":"9","to":"10:00"}]}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad window: got %d", w.Code)
	}
	if w := do(h, http.MethodPut, "/api/sources/nope/schedule", `{"windows":[]}`); w.Code != http.StatusNotFound {
		t.Errorf("unknown source: got %d", w.Code)
	}
}

func TestUpdateSchedulesPrunesTempAllow(t *testing.T) {
	na := &NoAds{}
	now := time.Now()
	m := map[string]time.Time{
		"expired.example": now.Add(-time.Minute),
		"active.example":  now.Add(10 * time.Minute),
	}
	na.reg().tempAllow.Store(&m)

	na.updateSchedules(now)
	got := na.reg().tempAllow.Load()
	if got == nil {
		t.Fatal("tempAllow is nil")
	}
	if _, ok := (*got)["expired.example"]; ok {
		t.Error("expired.example was not pruned")
	}
	if _, ok := (*got)["active.example"]; !ok {
		t.Error("active.example was pruned")
	}
}
