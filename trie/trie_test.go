package trie

import (
	"bytes"
	"testing"
)

func TestTrie(t *testing.T) {
	b := NewBuilder()
	b.Add("example.com")
	b.Add("*.google.com")
	b.Add("ads.yahoo.com")
	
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

func TestSerialization(t *testing.T) {
	b := NewBuilder()
	b.Add("example.com")
	b.Add("*.google.com")
	
	tr := b.Build()
	
	var buf bytes.Buffer
	if err := tr.WriteTo(&buf); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}
	
	tr2 := &Trie{}
	if err := tr2.ReadFrom(&buf); err != nil {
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
	b.Add("*.example.com")
	b.Add("a.example.com")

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
