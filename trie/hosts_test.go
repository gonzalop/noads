package trie

import (
	"reflect"
	"testing"
)

func TestHostsLineDomains(t *testing.T) {
	tests := []struct {
		line string
		want []string
	}{
		{"", nil},
		{"   ", nil},
		{"# comment", nil},
		{"! adblock comment", nil},
		{"example.com", []string{"example.com"}},
		{"  *.example.com  ", []string{"*.example.com"}},
		{"||ads.example.com^", []string{"ads.example.com"}},
		{"0.0.0.0 a.com b.com", []string{"a.com", "b.com"}},
		{"127.0.0.1 localhost", nil},
		{"127.0.0.1 localhost localhost.localdomain local", nil},
		{"0.0.0.0 0.0.0.0", nil},
		{"0.0.0.0 LocalHost ads.example", []string{"ads.example"}},
		{"localhost", []string{"localhost"}}, // only skipped on hosts-file lines
		{"10.0.0.1 internal.example", nil},
		{"two words", nil},
		{"0.0.0.0 ads.example.com # [WebBug]", []string{"ads.example.com"}},
		{"tracker.example.com #comment", []string{"tracker.example.com"}},
		{"   # indented comment", nil},
	}
	for _, tt := range tests {
		if got := HostsLineDomains(tt.line); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("HostsLineDomains(%q) = %q, want %q", tt.line, got, tt.want)
		}
	}
}
