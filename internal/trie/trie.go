package trie

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	FlagBlocked         uint8  = 1 << 0
	FlagBlockSubdomains uint8  = 1 << 1
	TrieVersion         uint32 = 7 // 8-byte nodes laid out level by level
)

// Node represents a node in the packed trie. It is 8 bytes:
//
//	ChildInfo: [FirstChildIdx:30 bits][Flags:2 bits]
//	LabelInfo: [LabelOffset:26 bits][LabelLen:6 bits]
//
// Nodes are laid out level by level, so the children of node i run from
// its FirstChildIdx up to the next node's FirstChildIdx (len(Nodes) for
// the last node) and no child count is stored. See Trie.Children.
type Node struct {
	ChildInfo uint32
	LabelInfo uint32
}

func (n *Node) FirstChildIdx() uint32 { return n.ChildInfo >> 2 }
func (n *Node) Flags() uint8          { return uint8(n.ChildInfo & 0x03) }
func (n *Node) LabelOffset() uint32   { return n.LabelInfo >> 6 }
func (n *Node) LabelLen() uint8       { return uint8(n.LabelInfo & 0x3F) }

// maxLabelBytes is the most label data a trie can hold: LabelOffset has
// 26 bits. A variable so tests can lower it.
var maxLabelBytes = 1 << 26

// Trie is the packed representation of the domain blocklist.
// It uses a single flat array of Nodes to maximize memory locality
// and eliminate the need for an external children indirection table.
type Trie struct {
	Nodes     []Node
	Labels    []byte
	BuildTime int64
}

// Children returns the range [first, end) of node i's children in Nodes.
func (t *Trie) Children(i uint32) (first, end uint32) {
	first = t.Nodes[i].FirstChildIdx()
	if int(i)+1 < len(t.Nodes) {
		end = t.Nodes[i+1].FirstChildIdx()
	} else {
		end = uint32(len(t.Nodes))
	}
	return first, end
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

	// Local copies let the compiler drop bounds checks it would otherwise
	// repeat through t on every step.
	nodes, labels := t.Nodes, t.Labels
	numNodes := uint32(len(nodes))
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
		if labelLenInt == 0 || labelLenInt > 63 {
			return inBlocked // No empty label or label > 63 can be in the Trie
		}
		labelLen := uint8(labelLenInt)
		label := domain[labelStart:labelEnd]
		label0 := label[0]
		if label0 >= 'A' && label0 <= 'Z' {
			label0 |= 0x20
		}

		// Inlined Children: the end is the next node's first child.
		first, end := nodes[currIdx].FirstChildIdx(), numNodes
		if next := currIdx + 1; next < numNodes {
			end = nodes[next].FirstChildIdx()
		}
		if first >= end {
			return inBlocked
		}

		childCount := end - first
		found := false

		// Single child fast-path
		if childCount == 1 {
			child := &nodes[first]
			childLabelLen := child.LabelLen()
			if childLabelLen == labelLen {
				childOff := child.LabelOffset()
				childLabel := labels[childOff : childOff+uint32(childLabelLen)]
				match := true
				for i := uint8(0); i < labelLen; i++ {
					ca := label[i]
					if ca >= 'A' && ca <= 'Z' {
						ca |= 0x20
					}
					if ca != childLabel[i] {
						match = false
						break
					}
				}
				if match {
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
					currIdx = first
					pos = labelStart - 1
					continue
				}
			}
			return inBlocked
		}

		// Binary search through children
		left, right := uint32(0), childCount-1

		for left <= right {
			mid := (left + right) >> 1
			childIdx := first + mid
			child := &nodes[childIdx]

			childOff := child.LabelOffset()
			childLabel0 := labels[childOff]

			if label0 < childLabel0 {
				if mid == 0 {
					break
				}
				right = mid - 1
				continue
			}
			if label0 > childLabel0 {
				left = mid + 1
				continue
			}

			// First character matches: compare full labels
			childLabelLen := child.LabelLen()
			minLen := childLabelLen
			if labelLen < minLen {
				minLen = labelLen
			}

			cmp := 0
			childLabel := labels[childOff : childOff+uint32(childLabelLen)]

			for i := uint8(1); i < minLen; i++ {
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

	return inBlocked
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

	const maxSanityNodes = 100_000_000 // 100M nodes cap (~800 MB)

	if header[1] > maxSanityNodes {
		return cr.n, fmt.Errorf("trie node count %d exceeds maximum sanity limit", header[1])
	}
	if header[2] > uint32(maxLabelBytes) {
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

	// Validate node structures to ensure indices are strictly within bounds.
	// The root's children start at 1 and every node's children start after
	// the node and where the previous node's end, as pack lays them out.
	// So the child ranges cover each node but the root exactly once, and
	// walks over the trie (see Entries) stay linear on any input that passes.
	numNodes := uint32(len(t.Nodes))
	numLabels := uint32(len(t.Labels))
	prevFirst := uint32(1)
	for i, node := range t.Nodes {
		off, labelLen := node.LabelOffset(), uint32(node.LabelLen())
		if i > 0 && labelLen == 0 {
			return cr.n, fmt.Errorf("node %d has empty label", i)
		}
		if off > numLabels || off+labelLen > numLabels {
			return cr.n, fmt.Errorf("node %d label range [%d, %d) out of bounds [0, %d)", i, off, off+labelLen, numLabels)
		}
		first := node.FirstChildIdx()
		if first > numNodes {
			return cr.n, fmt.Errorf("node %d children start at %d, past the end %d", i, first, numNodes)
		}
		if first <= uint32(i) {
			return cr.n, fmt.Errorf("node %d children start at %d, not after it", i, first)
		}
		if first < prevFirst || i == 0 && first != 1 {
			return cr.n, fmt.Errorf("node %d children start at %d, before the previous node's at %d", i, first, prevFirst)
		}
		prevFirst = first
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
			if f != 0 {
				n++
			}
			childIn = f&FlagBlockSubdomains != 0
		}
		first, end := t.Children(uint32(i))
		for c := first; c < end; c++ {
			inBlocked[c] = childIn
		}
	}
	return n
}
