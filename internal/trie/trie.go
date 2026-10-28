package trie

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	FlagBlocked         uint8  = 1 << 0
	FlagBlockSubdomains uint8  = 1 << 1
	TrieVersion         uint32 = 6 // [ChildrenLen:24 bits][LabelLen:6 bits][Flags:2 bits]
)

// Node represents a node in the packed trie.
// It is 12 bytes: 4 (LabelOffset) + 4 (FirstChildIdx) + 4 (PackedInfo)
// PackedInfo stores [ChildrenLen:24 bits][LabelLen:6 bits][Flags:2 bits].
// Children are packed contiguously in the Nodes array for better cache locality.
type Node struct {
	LabelOffset   uint32 // Offset into Labels array
	FirstChildIdx uint32 // Index into Nodes array where this node's children start
	PackedInfo    uint32 // [ChildrenLen:24 bits][LabelLen:6 bits][Flags:2 bits]
}

func (n *Node) ChildrenLen() uint32 { return n.PackedInfo >> 8 }
func (n *Node) LabelLen() uint8     { return uint8((n.PackedInfo >> 2) & 0x3F) }
func (n *Node) Flags() uint8        { return uint8(n.PackedInfo & 0x03) }

// Trie is the packed representation of the domain blocklist.
// It uses a single flat array of Nodes to maximize memory locality
// and eliminate the need for an external children indirection table.
type Trie struct {
	Nodes     []Node
	Labels    []byte
	BuildTime int64
}

// Search checks if a domain is blocked.
// domain should be a dot-separated string, e.g., "example.com." or "example.com"
// This implementation is allocation-free, scanning the domain right-to-left with binary search.
func (t *Trie) Search(domain string) bool {
	nlen := len(domain)
	if len(t.Nodes) == 0 || nlen == 0 {
		return false
	}

	// Remove trailing dot if present
	if domain[nlen-1] == '.' {
		domain = domain[:nlen-1]
		nlen--
	}

	if nlen == 0 {
		return false
	}

	currIdx := uint32(0) // Start at root (dummy node at index 0)
	pos := nlen
	// Set once an ancestor blocks its subdomains. Below that point the
	// nodes are allowlist exceptions; see Builder.resolve for the flags.
	inBlocked := false

	for pos > 0 {
		labelEnd := pos
		labelStart := pos - 1
		for labelStart >= 0 && domain[labelStart] != '.' {
			labelStart--
		}
		labelStart++

		labelLenInt := labelEnd - labelStart
		if labelLenInt > 63 {
			return inBlocked // No label > 63 can be in the Trie
		}
		labelLen := uint8(labelLenInt)
		label := domain[labelStart:labelEnd]

		node := &t.Nodes[currIdx]
		childCount := node.ChildrenLen()
		if childCount == 0 {
			return inBlocked
		}

		first := node.FirstChildIdx

		// Binary search through children
		left, right := uint32(0), childCount-1
		found := false

		for left <= right {
			mid := (left + right) >> 1
			childIdx := first + mid
			child := &t.Nodes[childIdx]

			childLabelLen := child.LabelLen()
			minLen := childLabelLen
			if labelLen < minLen {
				minLen = labelLen
			}

			cmp := 0
			// Use sub-slice for potential bounds-check elimination
			childLabel := t.Labels[child.LabelOffset : child.LabelOffset+uint32(childLabelLen)]

			for i := uint8(0); i < minLen; i++ {
				ca := label[i]
				// ASCII-only fast lowercase
				if ca >= 'A' && ca <= 'Z' {
					ca |= 0x20
				}
				cb := childLabel[i]

				if ca < cb {
					cmp = -1
					break
				} else if ca > cb {
					cmp = 1
					break
				}
			}

			if cmp == 0 {
				if labelLen < childLabelLen {
					cmp = -1
				} else if labelLen > childLabelLen {
					cmp = 1
				}
			}

			if cmp == 0 {
				flags := child.Flags()
				last := labelStart == 0
				if inBlocked {
					if flags == FlagBlocked|FlagBlockSubdomains {
						return false // allowed with all subdomains
					}
					if last {
						return flags&FlagBlocked == 0 // 01: allowed
					}
				} else {
					if last {
						return flags&FlagBlocked != 0
					}
					if flags&FlagBlockSubdomains != 0 {
						inBlocked = true
					}
				}
				currIdx = childIdx
				found = true
				break
			} else if cmp < 0 {
				if mid == 0 {
					break
				}
				right = mid - 1
			} else {
				left = mid + 1
			}
		}

		if !found {
			return inBlocked
		}
		pos = labelStart - 1
	}

	return false
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n += int64(n)
	return n, err
}

type countingReader struct {
	r io.Reader
	n int64
}

func (cr *countingReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	cr.n += int64(n)
	return n, err
}

// WriteTo serializes the trie to an io.Writer.
func (t *Trie) WriteTo(w io.Writer) (int64, error) {
	cw := &countingWriter{w: w}
	var header [3]uint32
	header[0] = TrieVersion
	header[1] = uint32(len(t.Nodes))
	header[2] = uint32(len(t.Labels))

	if err := binary.Write(cw, binary.LittleEndian, header); err != nil {
		return cw.n, err
	}
	if err := binary.Write(cw, binary.LittleEndian, t.BuildTime); err != nil {
		return cw.n, err
	}
	if err := binary.Write(cw, binary.LittleEndian, t.Nodes); err != nil {
		return cw.n, err
	}
	if _, err := cw.Write(t.Labels); err != nil {
		return cw.n, err
	}
	return cw.n, nil
}

// ReadFrom deserializes the trie from an io.Reader.
func (t *Trie) ReadFrom(r io.Reader) (int64, error) {
	cr := &countingReader{r: r}
	var header [3]uint32
	if err := binary.Read(cr, binary.LittleEndian, &header); err != nil {
		return cr.n, err
	}

	if header[0] != TrieVersion {
		return cr.n, fmt.Errorf("unsupported trie version: %d (expected %d)", header[0], TrieVersion)
	}

	if err := binary.Read(cr, binary.LittleEndian, &t.BuildTime); err != nil {
		return cr.n, err
	}

	const maxSanityNodes = 100_000_000  // 100M nodes cap (~1.2 GB)
	const maxSanityLabels = 500_000_000 // 500MB labels cap

	if header[1] > maxSanityNodes {
		return cr.n, fmt.Errorf("trie node count %d exceeds maximum sanity limit", header[1])
	}
	if header[2] > maxSanityLabels {
		return cr.n, fmt.Errorf("trie label size %d exceeds maximum sanity limit", header[2])
	}

	t.Nodes = make([]Node, header[1])
	if err := binary.Read(cr, binary.LittleEndian, t.Nodes); err != nil {
		return cr.n, err
	}

	t.Labels = make([]byte, header[2])
	if _, err := io.ReadFull(cr, t.Labels); err != nil {
		return cr.n, err
	}

	// Validate node structures to ensure indices are strictly within bounds
	// Children come after their parent, and every node but the root is
	// somebody's child once, as pack lays them out. This keeps walks over
	// the trie (see Entries) linear on any input that passes.
	numNodes := uint32(len(t.Nodes))
	numLabels := uint32(len(t.Labels))
	var totalChildren uint64
	for i, node := range t.Nodes {
		labelLen := uint32(node.LabelLen())
		if node.LabelOffset > numLabels || node.LabelOffset+labelLen > numLabels {
			return cr.n, fmt.Errorf("node %d label range [%d, %d) out of bounds [0, %d)", i, node.LabelOffset, node.LabelOffset+labelLen, numLabels)
		}
		childrenLen := node.ChildrenLen()
		if childrenLen > 0 {
			if node.FirstChildIdx >= numNodes || node.FirstChildIdx+childrenLen > numNodes {
				return cr.n, fmt.Errorf("node %d children range [%d, %d) out of bounds [0, %d)", i, node.FirstChildIdx, node.FirstChildIdx+childrenLen, numNodes)
			}
			if node.FirstChildIdx <= uint32(i) {
				return cr.n, fmt.Errorf("node %d children start at %d, not after it", i, node.FirstChildIdx)
			}
			totalChildren += uint64(childrenLen)
		}
	}
	if totalChildren != uint64(numNodes)-1 {
		return cr.n, fmt.Errorf("trie has %d nodes but %d child links", numNodes, totalChildren)
	}

	return cr.n, nil
}

// Entries returns the number of distinct entries in the trie: names and
// "*." wildcards, without duplicates or names already covered by a
// wildcard. Allowlist exceptions below a wildcard are not counted.
func (t *Trie) Entries() int {
	// inBlocked[i] reports whether an ancestor of node i blocks its
	// subdomains, which changes what its flags mean (see Builder.resolve).
	// Children always come after their parent, so one pass fills it.
	inBlocked := make([]bool, len(t.Nodes))
	n := 0
	for i := range t.Nodes {
		node := &t.Nodes[i]
		f := node.Flags()
		childIn := inBlocked[i]
		if !childIn {
			if f&FlagBlocked != 0 {
				n++
			}
			childIn = f&FlagBlockSubdomains != 0
		}
		first, end := node.FirstChildIdx, node.FirstChildIdx+node.ChildrenLen()
		for c := first; c < end && int(c) < len(inBlocked); c++ {
			inBlocked[c] = childIn
		}
	}
	return n
}
