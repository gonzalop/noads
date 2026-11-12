package trie

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// Layout of a serialized trie: a 12-byte header (version, node count,
// label bytes), the 8-byte build time, the nodes (8 bytes each: ChildInfo,
// LabelInfo) and the labels.
const (
	nodesStart = 20
	nodeSize   = 8
)

func serialized(t *testing.T) (data []byte, nodes, labels int) {
	t.Helper()
	b := NewBuilder()
	b.Add("example.com")
	b.Add("*.google.net") // two top-level labels: the root has 2 children
	tr := b.Build()
	var buf bytes.Buffer
	if _, err := tr.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	if first, end := tr.children(0); end-first < 2 {
		t.Fatalf("root has %d children, want at least 2", end-first)
	}
	return buf.Bytes(), tr.NodeCount(), len(tr.labels)
}

func TestReadFromCorrupt(t *testing.T) {
	_, nodes, labels := serialized(t)
	u32 := func(b []byte, off, v int) { binary.LittleEndian.PutUint32(b[off:], uint32(v)) }
	node := func(i, field int) int { return nodesStart + i*nodeSize + field*4 }
	// setFirst points node i's children at first, keeping its flags.
	setFirst := func(b []byte, i, first int) {
		p := node(i, 0)
		u32(b, p, first<<2|int(binary.LittleEndian.Uint32(b[p:])&3))
	}
	// setLabelOffset moves node i's label to off, keeping its length.
	setLabelOffset := func(b []byte, i, off int) {
		p := node(i, 1)
		u32(b, p, off<<6|int(binary.LittleEndian.Uint32(b[p:])&0x3F))
	}

	for _, tc := range []struct {
		name    string
		corrupt func(b []byte) []byte
	}{
		{"version", func(b []byte) []byte { u32(b, 0, 99); return b }},
		{"node count over cap", func(b []byte) []byte { u32(b, 4, 100_000_001); return b }},
		{"truncated huge node count", func(b []byte) []byte { u32(b, 4, 99_000_000); return b[:nodesStart] }},
		{"label bytes over cap", func(b []byte) []byte { u32(b, 8, 1<<26+1); return b }},
		{"empty", func(b []byte) []byte { return nil }},
		{"truncated header", func(b []byte) []byte { return b[:10] }},
		{"truncated nodes", func(b []byte) []byte { return b[:nodesStart+nodeSize+3] }},
		{"truncated labels", func(b []byte) []byte { return b[:len(b)-1] }},
		{"label offset past end", func(b []byte) []byte { setLabelOffset(b, 1, labels+1); return b }},
		{"label runs past end", func(b []byte) []byte { setLabelOffset(b, 1, labels); return b }},
		{"empty child label", func(b []byte) []byte { u32(b, node(1, 1), labels<<6); return b }},
		{"first child past end", func(b []byte) []byte { setFirst(b, nodes-1, nodes+1); return b }},
		{"children out of order", func(b []byte) []byte { setFirst(b, 1, nodes); return b }},
		{"children before parent", func(b []byte) []byte { setFirst(b, 1, 1); return b }},
		{"node is nobody's child", func(b []byte) []byte { setFirst(b, 0, 2); return b }},
		{"huge first child", func(b []byte) []byte { setFirst(b, 0, 1<<30-1); return b }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, _, _ := serialized(t)
			b := NewBuilder()
			b.Add("keep.example")
			tr := b.Build()
			wantNodes := tr.NodeCount()
			if _, err := tr.ReadFrom(bytes.NewReader(tc.corrupt(data))); err == nil {
				t.Error("ReadFrom accepted a corrupt trie")
			}
			if !tr.Search("keep.example.") || tr.NodeCount() != wantNodes {
				t.Errorf("ReadFrom mutated existing trie on error")
			}
		})
	}
}

// FuzzReadFrom checks that any input ReadFrom accepts can be searched
// without panicking.
func FuzzReadFrom(f *testing.F) {
	b := NewBuilder()
	b.Add("example.com")
	b.Add("*.google.net")
	b.Allow("mail.google.net")
	var buf bytes.Buffer
	b.Build().WriteTo(&buf)
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		var tr Trie
		if _, err := tr.ReadFrom(bytes.NewReader(data)); err != nil {
			return
		}
		for _, d := range []string{"example.com.", "a.google.net.", "mail.google.net.", "x.y.z.", "."} {
			tr.Search(d)
		}
		tr.Entries()
	})
}
