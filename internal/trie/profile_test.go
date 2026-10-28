package trie

import (
	"os"
	"testing"
)

// realTriePath is the trie BenchmarkRealData loads: $NOADS_BENCH_TRIE, or
// baddomains.bin at the repository root, which "go run ./cmd/builder" run
// from the root writes.
func realTriePath() string {
	if p := os.Getenv("NOADS_BENCH_TRIE"); p != "" {
		return p
	}
	return "../../baddomains.bin"
}

// BenchmarkRealData benchmarks search performance with real blocklist data
func BenchmarkRealData(b *testing.B) {
	tr := loadRealTrie(b)

	// Blocked domains for hit testing, taken from the trie itself.
	blockedDomains := sampleBlocked(tr, 100)
	if len(blockedDomains) == 0 {
		b.Fatal("the trie has no blocked domains")
	}
	for _, d := range blockedDomains {
		if !tr.Search(d) {
			b.Fatalf("sampled %q is not blocked", d)
		}
	}

	// Create some legitimate domains for miss testing
	legitimateDomains := []string{
		"google.com.",
		"github.com.",
		"stackoverflow.com.",
		"reddit.com.",
		"wikipedia.org.",
		"amazon.com.",
		"youtube.com.",
		"twitter.com.",
		"facebook.com.",
		"linkedin.com.",
	}

	b.Run("Hit-RealData", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			domain := blockedDomains[i%len(blockedDomains)]
			tr.Search(domain)
		}
	})

	b.Run("Miss-RealData", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			domain := legitimateDomains[i%len(legitimateDomains)]
			tr.Search(domain)
		}
	})

	b.Run("Mixed-RealData", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if i%2 == 0 {
				domain := blockedDomains[i%len(blockedDomains)]
				tr.Search(domain)
			} else {
				domain := legitimateDomains[i%len(legitimateDomains)]
				tr.Search(domain)
			}
		}
	})
}

// loadRealTrie loads the trie at realTriePath, skipping the benchmark when
// there is none.
func loadRealTrie(b *testing.B) *Trie {
	b.Helper()
	path := realTriePath()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		b.Skipf("no %s: run \"go run ./cmd/builder\" from the repository root, or set NOADS_BENCH_TRIE", path)
	}
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	tr := &Trie{}
	if _, err := tr.ReadFrom(f); err != nil {
		b.Fatalf("loading %s: %v", path, err)
	}
	b.Logf("Loaded %s: %d nodes, %d entries", path, len(tr.Nodes), tr.Entries())
	return tr
}

// sampleBlocked returns up to n names the trie blocks, spread over its
// top-level domains: each node's children are visited in turn, so the
// sample does not come from one corner of the trie.
func sampleBlocked(tr *Trie, n int) []string {
	type item struct {
		idx  uint32
		name string // the node's name with a trailing dot, "" for the root
	}
	var out []string
	queue := []item{{0, ""}}
	for len(queue) > 0 && len(out) < n {
		it := queue[0]
		queue = queue[1:]
		node := &tr.Nodes[it.idx]
		if it.idx != 0 {
			switch f := node.Flags(); {
			case f&FlagBlocked != 0:
				out = append(out, it.name)
			case f&FlagBlockSubdomains != 0:
				out = append(out, "x."+it.name) // only subdomains are blocked
			}
			if node.Flags()&FlagBlockSubdomains != 0 {
				continue // below are allowlist exceptions, not entries
			}
		}
		for c := node.FirstChildIdx; c < node.FirstChildIdx+node.ChildrenLen(); c++ {
			child := &tr.Nodes[c]
			label := string(tr.Labels[child.LabelOffset : child.LabelOffset+uint32(child.LabelLen())])
			queue = append(queue, item{c, label + "." + it.name})
		}
	}
	return out
}
