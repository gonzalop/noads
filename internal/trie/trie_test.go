package trie

import (
	"bytes"
	"strconv"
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
		{"..", true},
		{"*.", true},
		{"*..", true},
		{"a..", true},
		{".example.com", true},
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

	if tr.NodeCount() != tr2.NodeCount() {
		t.Errorf("Nodes count mismatch: %d != %d", tr.NodeCount(), tr2.NodeCount())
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
	if tr.NodeCount() != 3 {
		t.Errorf("Expected 3 nodes (root, com, example), got %d", tr.NodeCount())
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

func TestEntriesWithExceptions(t *testing.T) {
	b := NewBuilder()
	b.Add("*.wild.com")
	b.Add("plain.org")
	b.Allow("cdn.wild.com")     // allowed itself, subdomains still blocked
	b.Allow("*.media.wild.com") // allowed with all subdomains
	b.Allow("plain.org")        // removes the entry
	tr := b.Build()
	if got := tr.Entries(); got != 1 {
		t.Errorf("Entries() = %d, want 1 (only *.wild.com)", got)
	}

	// Wildcard with apex allowed still counts as an entry.
	b2 := NewBuilder()
	b2.Add("*.wild.com")
	b2.Allow("wild.com")
	if got := b2.Build().Entries(); got != 1 {
		t.Errorf("Entries() with allowed apex = %d, want 1", got)
	}
	// The exceptions still work.
	for d, want := range map[string]bool{
		"x.wild.com.": true, "cdn.wild.com.": false, "a.cdn.wild.com.": true,
		"a.media.wild.com.": false, "plain.org.": false,
	} {
		if got := tr.Search(d); got != want {
			t.Errorf("Search(%q) = %v, want %v", d, got, want)
		}
	}
}

func TestTooMuchLabelData(t *testing.T) {
	old := maxLabelBytes
	maxLabelBytes = 5
	defer func() { maxLabelBytes = old }()

	b := NewBuilder()
	for _, d := range []string{"a.com", "b.com", "a.com"} { // com, a, b: 5 bytes
		if err := b.Add(d); err != nil {
			t.Fatalf("Add(%q): %v", d, err)
		}
	}
	if err := b.Add("d.com"); err == nil || !strings.Contains(err.Error(), "label data") {
		t.Errorf("Add(d.com) = %v, want a too-much-label-data error", err)
	}
	if err := b.Allow("e.com"); err == nil {
		t.Error("Allow(e.com) succeeded past the limit")
	}
	tr := b.Build()
	if !tr.Search("b.com.") || tr.Search("d.com.") {
		t.Error("entries within the limit should still work")
	}
}

func TestSearchLabelLengthLimit(t *testing.T) {
	l63, l64 := strings.Repeat("a", 63), strings.Repeat("a", 64)
	b := NewBuilder()
	b.Add("*.wild.com")
	b.Add(l63 + ".exact.org")
	tr := b.Build()
	for d, want := range map[string]bool{
		l63 + ".wild.com.":  true, // looked up, covered by the wildcard
		l64 + ".wild.com.":  true, // too long for the trie, still under it
		l63 + ".exact.org.": true, // a 63-byte label is a normal entry
		l64 + ".exact.org.": false,
		l64 + ".com.":       false,
		"..":                false,
		"...":               false,
		".wild.com.":        true,
		"a..wild.com.":      true,
		".exact.org.":       false,
		"a..exact.org.":     false,
	} {
		if got := tr.Search(d); got != want {
			t.Errorf("Search(%q) = %v, want %v", d, got, want)
		}
	}
}

func TestLabelDeduplication(t *testing.T) {
	b := NewBuilder()
	if err := b.Add("ads.foo.com"); err != nil {
		t.Fatal(err)
	}
	if err := b.Add("ads.bar.com"); err != nil {
		t.Fatal(err)
	}
	if err := b.Add("ads.baz.org"); err != nil {
		t.Fatal(err)
	}
	tr := b.Build()

	// "ads" should appear only once in tr.labels
	if count := bytes.Count(tr.labels, []byte("ads")); count != 1 {
		t.Errorf("got %d occurrences of 'ads' in labels, want 1", count)
	}

	for _, domain := range []string{"ads.foo.com", "ads.bar.com", "ads.baz.org"} {
		if !tr.Search(domain) {
			t.Errorf("Search(%q) = false, want true", domain)
		}
	}
	if tr.Search("other.foo.com") {
		t.Errorf("Search(other.foo.com) = true, want false")
	}

	// Verify serialization round-trip
	var buf bytes.Buffer
	if _, err := tr.WriteTo(&buf); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	var tr2 Trie
	if _, err := tr2.ReadFrom(&buf); err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	for _, domain := range []string{"ads.foo.com", "ads.bar.com", "ads.baz.org"} {
		if !tr2.Search(domain) {
			t.Errorf("tr2.Search(%q) = false, want true", domain)
		}
	}
}

func TestBuilderSingleUse(t *testing.T) {
	mustPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s: expected panic after Build", name)
			}
		}()
		fn()
	}

	b := NewBuilder()
	if err := b.Add("a.example"); err != nil {
		t.Fatal(err)
	}
	tr := b.Build()
	if !tr.Search("a.example.") {
		t.Fatal("built trie missing a.example.")
	}

	mustPanic("Add", func() { _ = b.Add("b.example") })
	mustPanic("Allow", func() { _ = b.Allow("a.example") })
	mustPanic("Build", func() { _ = b.Build() })
}

func TestReadFromMultiChunk(t *testing.T) {
	b := NewBuilder()
	// Exceed both readChunkBytes/8 nodes (32768) and readChunkBytes labels (256 KB).
	const total = 35000
	for i := range total {
		if err := b.Add("host" + strconv.Itoa(i) + "padding.example.com"); err != nil {
			t.Fatal(err)
		}
	}
	tr := b.Build()
	var buf bytes.Buffer
	if _, err := tr.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	var got Trie
	if _, err := got.ReadFrom(&buf); err != nil {
		t.Fatal(err)
	}
	if got.NodeCount() != tr.NodeCount() {
		t.Fatalf("NodeCount = %d, want %d", got.NodeCount(), tr.NodeCount())
	}
	for _, i := range []int{0, 12345, total - 1} {
		if !got.Search("host" + strconv.Itoa(i) + "padding.example.com.") {
			t.Errorf("missing entry %d after multi-chunk ReadFrom", i)
		}
	}
}
