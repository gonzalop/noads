package main

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/gonzalop/noads/trie"
)

func TestParseHosts(t *testing.T) {
	input := `
# Comment
127.0.0.1 localhost
0.0.0.0 ads.example.com
tracker.example.com
||adblock.example.com^
`
	b := trie.NewBuilder()
	count, err := parseHosts(b, strings.NewReader(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if count != 4 {
		t.Errorf("expected 4 domains, got %d", count)
	}

	tr := b.Build()
	if !tr.Search("ads.example.com.") {
		t.Errorf("expected ads.example.com to be blocked")
	}
	if !tr.Search("adblock.example.com.") {
		t.Errorf("expected adblock.example.com to be blocked")
	}
}

func TestParseHostsScannerError(t *testing.T) {
	b := trie.NewBuilder()
	// Line exceeding 64KB (bufio.MaxScanTokenSize)
	longLine := "0.0.0.0 " + strings.Repeat("a", 70000) + ".com\n"
	_, err := parseHosts(b, strings.NewReader(longLine))
	if err == nil {
		t.Fatalf("expected scanner error for line exceeding 64KB, got nil")
	}
}

type mockCloser struct {
	closed bool
	err    error
}

func (m *mockCloser) Close() error {
	m.closed = true
	return m.err
}

func TestMultiCloser(t *testing.T) {
	c1 := &mockCloser{}
	c2 := &mockCloser{err: errors.New("close error")}
	mc := &multiCloser{
		Reader:  strings.NewReader("test"),
		closers: []io.Closer{c1, c2},
	}

	buf := make([]byte, 4)
	n, err := mc.Read(buf)
	if err != nil || n != 4 {
		t.Fatalf("unexpected read result: n=%d, err=%v", n, err)
	}

	closeErr := mc.Close()
	if closeErr == nil || closeErr.Error() != "close error" {
		t.Fatalf("expected close error, got: %v", closeErr)
	}
	if !c1.closed || !c2.closed {
		t.Fatalf("expected both closers to be called")
	}
}
