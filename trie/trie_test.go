package trie

import (
	"bytes"
	"strings"
	"testing"
)

func TestTrie(t *testing.T) {
	b := NewBuilder()
	_ = b.Add("example.com")
	_ = b.Add("*.google.com")
	_ = b.Add("ads.yahoo.com")

	tr := b.Build()

	tests := []struct {
		domain  string
		blocked bool
	}{
		{"example.com.", true},
		{"sub.example.com.", false},
		{"google.com.", true},
		{"www.google.com.", true},
		{"ads.google.com.", true},
		{"yahoo.com.", false},
		{"ads.yahoo.com.", true},
		{"sub.ads.yahoo.com.", false},
		{"other.com.", false},
	}

	for _, tc := range tests {
		got := tr.Search(tc.domain)
		if got != tc.blocked {
			t.Errorf("Search(%q) = %v; want %v", tc.domain, got, tc.blocked)
		}
	}
}

func TestInvalidDomains(t *testing.T) {
	b := NewBuilder()
	tests := []struct {
		domain  string
		wantErr bool
	}{
		{"", true},
		{".", true},
		{"a..b", true},
		{"verylonglabel" + strings.Repeat("a", 60), true},
		{strings.Repeat("a.", 126) + "com", true},  // 126 * 2 + 3 = 255
		{strings.Repeat("a.", 125) + "com", false}, // 125 * 2 + 3 = 253
		{"valid.com", false},
		{"*.wildcard.com", false},
		{"Mixed-Case_1.Example.COM", false},
		{"<html><body>nope</body></html>", true},
		{"http://example.com/path", true},
		{"a*.example.com", true},
		{"*.*.example.com", true},
		{"exa mple.com", true},
	}

	for _, tc := range tests {
		err := b.Add(tc.domain)
		if (err != nil) != tc.wantErr {
			t.Errorf("Add(%q) error = %v; wantErr %v", tc.domain, err, tc.wantErr)
		}
	}
}

func TestSerialization(t *testing.T) {
	b := NewBuilder()
	_ = b.Add("example.com")
	_ = b.Add("*.google.com")

	tr := b.Build()

	var buf bytes.Buffer
	if _, err := tr.WriteTo(&buf); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}

	tr2 := &Trie{}
	if _, err := tr2.ReadFrom(&buf); err != nil {
		t.Fatalf("ReadFrom failed: %v", err)
	}

	if len(tr.Nodes) != len(tr2.Nodes) {
		t.Errorf("Nodes count mismatch: %d != %d", len(tr.Nodes), len(tr2.Nodes))
	}

	tests := []struct {
		domain  string
		blocked bool
	}{
		{"example.com.", true},
		{"www.google.com.", true},
		{"other.com.", false},
	}

	for _, tc := range tests {
		got := tr2.Search(tc.domain)
		if got != tc.blocked {
			t.Errorf("Search(%q) after reload = %v; want %v", tc.domain, got, tc.blocked)
		}
	}
}

func TestRedundantWildcards(t *testing.T) {
	b := NewBuilder()
	_ = b.Add("*.example.com")
	_ = b.Add("a.example.com")

	tr := b.Build()

	// Root (0), com (1), example (2)
	// 'a' (3) should be pruned.
	if len(tr.Nodes) != 3 {
		t.Errorf("Expected 3 nodes (root, com, example), got %d", len(tr.Nodes))
	}

	// Verify it still works
	if !tr.Search("a.example.com") {
		t.Error("a.example.com should be blocked")
	}
	if !tr.Search("b.example.com") {
		t.Error("b.example.com should be blocked (by wildcard)")
	}
}

func TestEntries(t *testing.T) {
	b := NewBuilder()
	for _, d := range []string{"a.com", "a.com", "*.b.com", "x.b.com", "c.org"} {
		if err := b.Add(d); err != nil {
			t.Fatal(err)
		}
	}
	// a.com once, *.b.com covering x.b.com, c.org.
	if got := b.Build().Entries(); got != 3 {
		t.Errorf("Entries() = %d, want 3", got)
	}
	if got := NewBuilder().Build().Entries(); got != 0 {
		t.Errorf("empty trie: Entries() = %d, want 0", got)
	}
}
