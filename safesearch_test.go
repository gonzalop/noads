package noads

import (
	"testing"

	"github.com/miekg/dns"
)

func TestSafeSearchTarget(t *testing.T) {
	tests := []struct {
		name  string
		qtype uint16
		want  string
	}{
		{"google.com.", dns.TypeA, "forcesafesearch.google.com."},
		{"www.google.com.", dns.TypeAAAA, "forcesafesearch.google.com."},
		{"google.co.uk.", dns.TypeA, "forcesafesearch.google.com."},
		{"www.google.co.uk.", dns.TypeA, "forcesafesearch.google.com."},
		{"google.de.", dns.TypeA, "forcesafesearch.google.com."},
		{"www.google.co.jp.", dns.TypeA, "forcesafesearch.google.com."},
		{"google.cat.", dns.TypeA, "forcesafesearch.google.com."},
		{"google.evil.com.", dns.TypeA, ""},
		{"www.google.evil.com.", dns.TypeA, ""},
		{"google.local.", dns.TypeA, ""},
		{"forcesafesearch.google.com.", dns.TypeA, ""},
		{"mail.google.com.", dns.TypeA, ""},
		{"docs.google.com.", dns.TypeA, ""},
		{"googleblog.com.", dns.TypeA, ""},
		{"google.com.", dns.TypeMX, ""}, // only A/AAAA/CNAME/HTTPS

		{"bing.com.", dns.TypeA, "strict.bing.com."},
		{"www.bing.com.", dns.TypeAAAA, "strict.bing.com."},
		{"strict.bing.com.", dns.TypeA, ""},
		{"api.bing.com.", dns.TypeA, ""},

		{"duckduckgo.com.", dns.TypeA, "safe.duckduckgo.com."},
		{"www.duckduckgo.com.", dns.TypeA, "safe.duckduckgo.com."},
		{"safe.duckduckgo.com.", dns.TypeA, ""},

		{"youtube.com.", dns.TypeA, "restrict.youtube.com."},
		{"www.youtube.com.", dns.TypeAAAA, "restrict.youtube.com."},
		{"m.youtube.com.", dns.TypeA, "restrict.youtube.com."},
		{"youtubei.googleapis.com.", dns.TypeA, "restrict.youtube.com."},
		{"restrict.youtube.com.", dns.TypeA, ""},

		{"yandex.ru.", dns.TypeA, "family.yandex.ru."},
		{"www.yandex.com.", dns.TypeA, "family.yandex.ru."},
		{"ya.ru.", dns.TypeA, "family.yandex.ru."},
		{"family.yandex.ru.", dns.TypeA, ""},

		{"example.com.", dns.TypeA, ""},
	}

	for _, tt := range tests {
		got := safeSearchTarget(tt.name, tt.qtype)
		if got != tt.want {
			t.Errorf("safeSearchTarget(%q, %v) = %q, want %q", tt.name, tt.qtype, got, tt.want)
		}
	}
}

func TestSafeSearchRecords(t *testing.T) {
	// A record flattening on apex
	rrs, ok := safeSearchRecords("youtube.com.", dns.TypeA, dns.ClassINET, 10)
	if !ok || len(rrs) != 1 {
		t.Fatalf("youtube.com A: ok %v, len %d", ok, len(rrs))
	}
	a, ok := rrs[0].(*dns.A)
	if !ok || a.A.String() != "216.239.38.120" {
		t.Errorf("youtube.com A = %v, want 216.239.38.120", rrs[0])
	}

	// AAAA record flattening on apex
	rrs, ok = safeSearchRecords("youtube.com.", dns.TypeAAAA, dns.ClassINET, 10)
	if !ok || len(rrs) != 1 {
		t.Fatalf("youtube.com AAAA: ok %v, len %d", ok, len(rrs))
	}
	aaaa, ok := rrs[0].(*dns.AAAA)
	if !ok || aaaa.AAAA.String() != "2001:4860:4802:32::78" {
		t.Errorf("youtube.com AAAA = %v, want 2001:4860:4802:32::78", rrs[0])
	}

	// Subdomain A record flattening
	rrs, ok = safeSearchRecords("www.google.com.", dns.TypeA, dns.ClassINET, 10)
	if !ok || len(rrs) != 1 {
		t.Fatalf("www.google.com A: ok %v, len %d", ok, len(rrs))
	}
	if a, ok := rrs[0].(*dns.A); !ok || a.A.String() != "216.239.38.120" {
		t.Errorf("www.google.com A = %v, want 216.239.38.120", rrs[0])
	}

	// CNAME query returns CNAME
	rrs, ok = safeSearchRecords("www.google.com.", dns.TypeCNAME, dns.ClassINET, 10)
	if !ok || len(rrs) != 1 {
		t.Fatalf("www.google.com CNAME: ok %v, len %d", ok, len(rrs))
	}
	cname, ok := rrs[0].(*dns.CNAME)
	if !ok || cname.Target != "forcesafesearch.google.com." {
		t.Errorf("www.google.com CNAME = %v, want forcesafesearch.google.com.", rrs[0])
	}

	// DuckDuckGo AAAA (no IPv6) returns NODATA
	rrs, ok = safeSearchRecords("duckduckgo.com.", dns.TypeAAAA, dns.ClassINET, 10)
	if !ok || len(rrs) != 0 {
		t.Errorf("duckduckgo.com AAAA: ok %v, len %d (want 0)", ok, len(rrs))
	}

	// HTTPS returns NODATA
	rrs, ok = safeSearchRecords("google.com.", dns.TypeHTTPS, dns.ClassINET, 10)
	if !ok || len(rrs) != 0 {
		t.Errorf("google.com HTTPS: ok %v, len %d (want 0)", ok, len(rrs))
	}

	// Non-IN query class does not match
	if _, ok = safeSearchRecords("google.com.", dns.TypeA, dns.ClassCHAOS, 10); ok {
		t.Error("ClassCHAOS should not match SafeSearch")
	}

	// Unrelated domain
	_, ok = safeSearchRecords("example.com.", dns.TypeA, dns.ClassINET, 10)
	if ok {
		t.Error("example.com should not match SafeSearch")
	}
}
