package noads

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// window is a time range on some weekdays when a source is active. From
// and To are "HH:MM" in the server's local time. A window whose To is not
// after From crosses midnight: "21:00"–"07:00" on Monday runs until 07:00
// on Tuesday. From equal to To means the whole day.
type window struct {
	Days []time.Weekday `json:"days"` // 0 is Sunday
	From string         `json:"from"`
	To   string         `json:"to"`

	// Parsed by validateSchedule: minutes after midnight, and a bit per
	// weekday.
	from, to int
	days     uint8
}

const maxWindows = 10

// clockMinutes parses "HH:MM" into minutes after midnight.
func clockMinutes(s string) (int, error) {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	if len(s) != 5 || s[2] != ':' || !digit(s[0]) || !digit(s[1]) || !digit(s[3]) || !digit(s[4]) {
		return 0, fmt.Errorf("time %q is not HH:MM", s)
	}
	h := int(s[0]-'0')*10 + int(s[1]-'0')
	m := int(s[3]-'0')*10 + int(s[4]-'0')
	if h > 23 || m > 59 {
		return 0, fmt.Errorf("time %q is not HH:MM", s)
	}
	return h*60 + m, nil
}

// validateSchedule checks windows and returns them with sorted, unique
// days.
func validateSchedule(ws []window) ([]window, error) {
	if len(ws) > maxWindows {
		return nil, fmt.Errorf("at most %d time windows", maxWindows)
	}
	out := make([]window, 0, len(ws))
	for i, w := range ws {
		if len(w.Days) == 0 {
			return nil, fmt.Errorf("window %d has no days", i+1)
		}
		days := slices.Clone(w.Days)
		slices.Sort(days)
		days = slices.Compact(days)
		if days[0] < time.Sunday || days[len(days)-1] > time.Saturday {
			return nil, fmt.Errorf("window %d has an invalid day", i+1)
		}
		from, err := clockMinutes(w.From)
		if err != nil {
			return nil, fmt.Errorf("window %d: %w", i+1, err)
		}
		to, err := clockMinutes(w.To)
		if err != nil {
			return nil, fmt.Errorf("window %d: %w", i+1, err)
		}
		pw := window{Days: days, From: w.From, To: w.To, from: from, to: to}
		for _, d := range days {
			pw.days |= 1 << d
		}
		out = append(out, pw)
	}
	return out, nil
}

// contains reports whether t falls in the window. The window must come
// from validateSchedule.
func (w window) contains(t time.Time) bool {
	m := t.Hour()*60 + t.Minute()
	today := w.days&(1<<t.Weekday()) != 0
	yesterday := w.days&(1<<((t.Weekday()+6)%7)) != 0
	switch {
	case w.from < w.to:
		return today && m >= w.from && m < w.to
	case w.from > w.to: // crosses midnight
		return today && m >= w.from || yesterday && m < w.to
	default: // whole day
		return today
	}
}

// scheduledOn reports whether a schedule lets its source be active at t.
// No windows means always.
func scheduledOn(ws []window, t time.Time) bool {
	if len(ws) == 0 {
		return true
	}
	for _, w := range ws {
		if w.contains(t) {
			return true
		}
	}
	return false
}

// nextChange returns when scheduledOn(ws, ·) next flips after t, to the
// minute, or the zero time if it never does (no windows, or always on).
func nextChange(ws []window, t time.Time) time.Time {
	if len(ws) == 0 {
		return time.Time{}
	}
	// The state depends only on the weekday and the clock, so it can only
	// change at midnight, at a window's From or To, or where the clock
	// jumps for daylight saving. Jump from one such minute to the next.
	bounds := []int{0}
	for _, w := range ws {
		bounds = append(bounds, w.from, w.to)
	}
	slices.Sort(bounds)
	bounds = slices.Compact(bounds)
	clock := func(t time.Time) int {
		h, m, _ := t.Clock()
		return h*60 + m
	}

	now := scheduledOn(ws, t)
	m := t.Truncate(time.Minute)
	end := m.Add(8 * 24 * time.Hour) // a week and a day covers every pattern
	for m.Before(end) {
		c := clock(m)
		target := 24 * 60 // next midnight
		if i, _ := slices.BinarySearch(bounds, c+1); i < len(bounds) {
			target = bounds[i]
		}
		next := m.Add(time.Duration(target-c) * time.Minute)
		if clock(next) != target%(24*60) {
			next = m.Add(time.Minute) // the clock jumps on the way: go a minute at a time
		}
		m = next
		if scheduledOn(ws, m) != now {
			return m
		}
	}
	return time.Time{}
}

// updateSchedules sets which sources are outside their schedule at t. It
// runs once a minute, so lookups only read a flag.
func (na *NoAds) updateSchedules(t time.Time) {
	for _, s := range na.reg().all() {
		ws := s.schedule()
		off := !scheduledOn(ws, t)
		if s.schedOff.Swap(off) != off {
			state := "on"
			if off {
				state = "off"
			}
			log.Infof("Source %q is now scheduled %s", s.Name(), state)
		}
	}
	for {
		m := na.reg().tempAllow.Load()
		if m == nil || len(*m) == 0 {
			break
		}
		hasExpired := false
		for _, v := range *m {
			if !t.Before(v) {
				hasExpired = true
				break
			}
		}
		if !hasExpired {
			break
		}
		fresh := make(map[string]time.Time)
		for k, v := range *m {
			if t.Before(v) {
				fresh[k] = v
			}
		}
		if na.reg().tempAllow.CompareAndSwap(m, &fresh) {
			break
		}
	}
}

// runSchedules updates schedules at the start of every minute until quit
// is closed.
func (na *NoAds) runSchedules(quit <-chan struct{}) {
	for {
		now := time.Now()
		na.updateSchedules(now)
		next := now.Truncate(time.Minute).Add(time.Minute)
		select {
		case <-time.After(time.Until(next)):
		case <-quit:
			return
		}
	}
}

type scheduleError struct{ err error }

func (e scheduleError) Error() string { return e.err.Error() }
func (e scheduleError) Unwrap() error { return e.err }

// setSchedule replaces a source's schedule and saves it.
func (na *NoAds) setSchedule(dir string, s *source, ws []window) error {
	ws, err := validateSchedule(ws)
	if err != nil {
		return scheduleError{err}
	}
	r := na.reg()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.get(s.id) != s {
		return errUnknownSource
	}
	old := s.schedule()
	s.sched.Store(&ws)
	if err := na.saveSettingsLocked(dir); err != nil {
		s.sched.Store(&old)
		return errors.Join(errors.New("not saved"), err)
	}
	na.updateSchedules(time.Now())
	return nil
}
