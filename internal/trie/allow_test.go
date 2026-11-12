package trie

import (
	"bytes"
	"testing"
)

func TestAllow(t *testing.T) {
	b := NewBuilder()
	for _, d := range []string{
		"ads.example.com",
		"tracker.example.com",
		"*.wild.com",
		"*.deep.org",
		"*.self.net",
		"*.gone.io",
		"x.gone.io",
	} {
		if err := b.Add(d); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{
		"tracker.example.com",   // exact block removed
		"cdn.wild.com",          // exception below a wildcard
		"*.media.wild.com",      // exception subtree below a wildcard
		"a.b.deep.org",          // deep exception; b.deep.org stays blocked
		"self.net",              // the wildcard's own name only
		"*.gone.io",             // everything under gone.io
		"unrelated.example.net", // allowing something not blocked is a no-op
	} {
		if err := b.Allow(d); err != nil {
			t.Fatal(err)
		}
	}
	tr := b.Build()

	tests := map[string]bool{
		"ads.example.com":       true,
		"tracker.example.com":   false,
		"example.com":           false,
		"wild.com":              true,
		"x.wild.com":            true,
		"cdn.wild.com":          false,
		"img.cdn.wild.com":      true, // exact allow does not cover subdomains
		"media.wild.com":        false,
		"a.media.wild.com":      false,
		"b.deep.org":            true,
		"a.b.deep.org":          false,
		"z.a.b.deep.org":        true,
		"self.net":              false,
		"sub.self.net":          true,
		"gone.io":               false,
		"x.gone.io":             false,
		"unrelated.example.net": false,
	}
	check := func(tr *Trie, when string) {
		for d, want := range tests {
			if got := tr.Search(d + "."); got != want {
				t.Errorf("%s: Search(%q) = %v, want %v", when, d, got, want)
			}
		}
	}
	check(tr, "built")

	var buf bytes.Buffer
	if _, err := tr.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	var tr2 Trie
	if _, err := tr2.ReadFrom(&buf); err != nil {
		t.Fatal(err)
	}
	check(&tr2, "reloaded")
}

// Allowing a name that is not blocked must not add nodes.
func TestAllowAddsNoNodesOutsideBlocks(t *testing.T) {
	b := NewBuilder()
	b.Add("ads.example.com")
	n := builderWith(t, "ads.example.com").Build().NodeCount()
	b.Allow("other.example.org")
	b.Allow("*.example.net")
	if got := b.Build().NodeCount(); got != n {
		t.Errorf("got %d nodes, want %d", got, n)
	}
}

func TestAllowInvalid(t *testing.T) {
	b := NewBuilder()
	if err := b.Allow("bad..domain"); err == nil {
		t.Error("expected an error")
	}
}

func builderWith(t *testing.T, domains ...string) *Builder {
	t.Helper()
	b := NewBuilder()
	for _, d := range domains {
		if err := b.Add(d); err != nil {
			t.Fatal(err)
		}
	}
	return b
}
