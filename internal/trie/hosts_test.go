package trie

import (
	"reflect"
	"strings"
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
		{"||ads.example.com^", []string{"*.ads.example.com"}},
		{"||ads.example.com", []string{"*.ads.example.com"}},
		{"||*.ads.example.com^", []string{"*.ads.example.com"}},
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

func TestAddLines(t *testing.T) {
	b := NewBuilder()
	var rejected []string
	n, err := AddLines(strings.NewReader("# c\n0.0.0.0 a.example b.example\nbad!name\n||c.example^\n"), b.Add, func(d string, _ error) {
		rejected = append(rejected, d)
	})
	if err != nil || n != 3 || !reflect.DeepEqual(rejected, []string{"bad!name"}) {
		t.Fatalf("got %d, %v, rejected %q", n, err, rejected)
	}
	tr := b.Build()
	if !tr.Search("b.example") || !tr.Search("c.example") {
		t.Error("domains missing from the trie")
	}
	// An adblock rule covers subdomains too; a plain domain does not.
	if !tr.Search("ads.c.example") || tr.Search("ads.b.example") {
		t.Error("||c.example^ should cover its subdomains, and only it")
	}
	// Every reader of a list stops at the same line limit.
	if _, err := AddLines(strings.NewReader(strings.Repeat("a", 70<<10)+"\n"), NewBuilder().Add, nil); err == nil {
		t.Error("expected an error for a line over 64 KB")
	}
}
