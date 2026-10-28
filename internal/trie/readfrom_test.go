package trie

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// Layout of a serialized trie: a 12-byte header (version, node count,
// label bytes), the 8-byte build time, the nodes (12 bytes each) and the
// labels.
const (
	nodesStart = 20
	nodeSize   = 12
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
	if tr.Nodes[0].ChildrenLen() < 2 {
		t.Fatalf("root has %d children, want at least 2", tr.Nodes[0].ChildrenLen())
	}
	return buf.Bytes(), len(tr.Nodes), len(tr.Labels)
}

func TestReadFromCorrupt(t *testing.T) {
	_, nodes, labels := serialized(t)
	u32 := func(b []byte, off, v int) { binary.LittleEndian.PutUint32(b[off:], uint32(v)) }
	node := func(i, field int) int { return nodesStart + i*nodeSize + field*4 }

	for _, tc := range []struct {
		name    string
		corrupt func(b []byte) []byte
	}{
		{"version", func(b []byte) []byte { u32(b, 0, 99); return b }},
		{"node count over cap", func(b []byte) []byte { u32(b, 4, 100_000_001); return b }},
		{"label bytes over cap", func(b []byte) []byte { u32(b, 8, 500_000_001); return b }},
		{"empty", func(b []byte) []byte { return nil }},
		{"truncated header", func(b []byte) []byte { return b[:10] }},
		{"truncated nodes", func(b []byte) []byte { return b[:nodesStart+nodeSize+3] }},
		{"truncated labels", func(b []byte) []byte { return b[:len(b)-1] }},
		{"label offset past end", func(b []byte) []byte { u32(b, node(1, 0), labels+1); return b }},
		{"label runs past end", func(b []byte) []byte { u32(b, node(1, 0), labels); return b }},
		{"first child past end", func(b []byte) []byte { u32(b, node(0, 1), nodes); return b }},
		{"children run past end", func(b []byte) []byte { u32(b, node(0, 1), nodes-1); return b }},
		{"children before parent", func(b []byte) []byte {
			// Point the last node with children at the root's children.
			for i := nodes - 1; i > 0; i-- {
				if binary.LittleEndian.Uint32(b[node(i, 2):])>>8 != 0 {
					u32(b, node(i, 1), 1)
					return b
				}
			}
			t.Fatal("no inner node")
			return b
		}},
		{"node is nobody's child", func(b []byte) []byte {
			// The root drops its last child, which stays in the array.
			p := node(0, 2)
			u32(b, p, int(binary.LittleEndian.Uint32(b[p:])-1<<8))
			return b
		}},
		{"huge child count", func(b []byte) []byte {
			p := node(0, 2)
			u32(b, p, int(binary.LittleEndian.Uint32(b[p:])|0xFFFFFF<<8))
			return b
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, _, _ := serialized(t)
			var tr Trie
			if _, err := tr.ReadFrom(bytes.NewReader(tc.corrupt(data))); err == nil {
				t.Error("ReadFrom accepted a corrupt trie")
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
