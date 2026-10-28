package trie

import (
	"bufio"
	"os"
	"testing"
)

// BenchmarkRealData benchmarks search performance with real blocklist data
func BenchmarkRealData(b *testing.B) {
	// Load the real trie from baddomains.bin
	tr := loadRealTrie(b)

	// Load some real blocked domains for hit testing
	blockedDomains := loadSampleDomains(b, "../baddomains.txt", 100)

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

// loadRealTrie loads the trie from baddomains.bin or builds from text files
func loadRealTrie(b *testing.B) *Trie {
	b.Helper()

	// Try loading from binary first
	if f, err := os.Open("../baddomains.bin"); err == nil {
		defer f.Close()
		tr := &Trie{}
		if _, err := tr.ReadFrom(f); err == nil {
			b.Logf("Loaded trie from baddomains.bin: %d nodes", len(tr.Nodes))
			return tr
		}
		b.Logf("Failed to load baddomains.bin: %v, falling back to text", err)
	}

	// Fallback to building from text files
	builder := NewBuilder()

	// Load baddomains.txt
	if f, err := os.Open("../baddomains.txt"); err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		count := 0
		for scanner.Scan() {
			domain := scanner.Text()
			if domain != "" {
				_ = builder.Add(domain)
				count++
			}
		}
		b.Logf("Loaded %d domains from baddomains.txt", count)
	}

	// Load extra.domains
	if f, err := os.Open("../extra.domains"); err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		count := 0
		for scanner.Scan() {
			domain := scanner.Text()
			if domain != "" {
				_ = builder.Add(domain)
				count++
			}
		}
		b.Logf("Loaded %d domains from extra.domains", count)
	}

	tr := builder.Build()
	b.Logf("Built trie: %d nodes", len(tr.Nodes))
	return tr
}

// loadSampleDomains loads a sample of domains from a file for testing
func loadSampleDomains(b *testing.B, path string, maxCount int) []string {
	b.Helper()

	f, err := os.Open(path)
	if err != nil {
		b.Fatalf("Failed to open %s: %v", path, err)
	}
	defer f.Close()

	var domains []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() && len(domains) < maxCount {
		domain := scanner.Text()
		if domain != "" {
			// Add trailing dot if not present (DNS format)
			if domain[len(domain)-1] != '.' {
				domain += "."
			}
			domains = append(domains, domain)
		}
	}

	if err := scanner.Err(); err != nil {
		b.Fatalf("Error reading %s: %v", path, err)
	}

	b.Logf("Loaded %d sample domains from %s", len(domains), path)
	return domains
}
