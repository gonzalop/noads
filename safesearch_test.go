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
