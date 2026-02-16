package trie

import (
	"fmt"
	"testing"
)

// BenchmarkSearch tests search performance with various scenarios
func BenchmarkSearch(b *testing.B) {
	builder := NewBuilder()

	// Add realistic number of domains (similar to a small blocklist)
	for i := range 10000 {
		_ = builder.Add(fmt.Sprintf("ad%d.example.com", i))
		_ = builder.Add(fmt.Sprintf("tracker%d.net", i))
		_ = builder.Add(fmt.Sprintf("*.analytics%d.org", i))
	}

	// Add some common TLDs with many children
	for i := range 100 {
		_ = builder.Add(fmt.Sprintf("domain%d.com", i))
		_ = builder.Add(fmt.Sprintf("site%d.net", i))
		_ = builder.Add(fmt.Sprintf("page%d.org", i))
	}

	tr := builder.Build()

	b.Run("Hit-Exact", func(b *testing.B) {
		domain := "ad5000.example.com."
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tr.Search(domain)
		}
	})

	b.Run("Hit-Wildcard", func(b *testing.B) {
		domain := "foo.analytics5000.org."
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tr.Search(domain)
		}
	})

	b.Run("Miss-NoTLD", func(b *testing.B) {
		domain := "notblocked.xyz."
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tr.Search(domain)
		}
	})

	b.Run("Miss-WrongSLD", func(b *testing.B) {
		domain := "notblocked.com."
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tr.Search(domain)
		}
	})

	b.Run("DeepDomain", func(b *testing.B) {
		domain := "a.b.c.d.e.f.g.h.i.j.ad5000.example.com."
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tr.Search(domain)
		}
	})

	b.Run("ShortDomain", func(b *testing.B) {
		domain := "domain50.com."
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tr.Search(domain)
		}
	})

	b.Run("MixedCase", func(b *testing.B) {
		domain := "Ad5000.Example.COM."
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tr.Search(domain)
		}
	})

	b.Run("AlreadyLowercase", func(b *testing.B) {
		domain := "ad5000.example.com."
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tr.Search(domain)
		}
	})
}

// BenchmarkBuild tests build performance with various sizes
func BenchmarkBuild(b *testing.B) {
	b.Run("Small-1K", func(b *testing.B) {
		domains := make([]string, 1000)
		for i := range 1000 {
			domains[i] = fmt.Sprintf("domain%d.com", i)
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			builder := NewBuilder()
			for _, d := range domains {
				_ = builder.Add(d)
			}
			_ = builder.Build()
		}
	})

	b.Run("Medium-10K", func(b *testing.B) {
		domains := make([]string, 10000)
		for i := range 10000 {
			domains[i] = fmt.Sprintf("domain%d.com", i)
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			builder := NewBuilder()
			for _, d := range domains {
				_ = builder.Add(d)
			}
			_ = builder.Build()
		}
	})

	b.Run("Large-100K", func(b *testing.B) {
		domains := make([]string, 100000)
		for i := range 100000 {
			domains[i] = fmt.Sprintf("domain%d.com", i)
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			builder := NewBuilder()
			for _, d := range domains {
				_ = builder.Add(d)
			}
			_ = builder.Build()
		}
	})
}
