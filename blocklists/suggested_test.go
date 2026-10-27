package blocklists

import "testing"

func TestSuggestedLists(t *testing.T) {
	if len(SuggestedLists) == 0 {
		t.Fatal("SuggestedLists is empty")
	}

	seen := make(map[string]bool)
	for i, s := range SuggestedLists {
		if s.Name == "" {
			t.Errorf("list %d: empty name", i)
		}
		if len(s.Name) > maxNameLen {
			t.Errorf("list %d (%s): name exceeds %d characters", i, s.Name, maxNameLen)
		}
		if s.Category == "" {
			t.Errorf("list %d (%s): empty category", i, s.Name)
		}
		if s.Description == "" {
			t.Errorf("list %d (%s): empty description", i, s.Name)
		}
		if err := ValidateURL(s.URL); err != nil {
			t.Errorf("list %d (%s): invalid URL %q: %v", i, s.Name, s.URL, err)
		}
		if seen[s.URL] {
			t.Errorf("list %d (%s): duplicate URL %q", i, s.Name, s.URL)
		}
		seen[s.URL] = true
	}
}
