package trie

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	FlagBlocked         uint8  = 1 << 0
	FlagBlockSubdomains uint8  = 1 << 1
	TrieVersion         uint32 = 3 // Bumped for uint32 ChildrenLen + struct reordering
)

// Node represents a node in the packed trie.
type Node struct {
	LabelOffset uint32 // Offset into Labels array
	ChildrenIdx uint32 // Index into Children array where this node's children start
	ChildrenLen uint32 // Number of children this node has (changed from uint16 to fix overflow)
	LabelLen    uint8  // Length of this node's label
	Flags       uint8  // FlagBlocked, FlagBlockSubdomains
}

// Trie is the packed representation of the domain blocklist.
type Trie struct {
	Nodes     []Node
	Labels    []byte
	Children  []uint32 // Flat array of child node indices (sorted by label)
	BuildTime int64
}

// Search checks if a domain is blocked.
// domain should be a dot-separated string, e.g., "example.com." or "example.com"
// This implementation is allocation-free, scanning the domain right-to-left with binary search.
func (t *Trie) Search(domain string) bool {
	if len(t.Nodes) == 0 || domain == "" {
		return false
	}

	// Remove trailing dot if present
	if domain[len(domain)-1] == '.' {
		domain = domain[:len(domain)-1]
	}

	if domain == "" {
		return false
	}

	currIdx := uint32(0) // Start at root (dummy node at index 0)

	// Scan domain right-to-left, extracting labels without allocation
	pos := len(domain) // Start at end of string

	for pos > 0 {
		// Find the next dot (or start of string) going backwards
		labelEnd := pos
		labelStart := pos - 1

		// Scan backwards to find the start of this label
		for labelStart >= 0 && domain[labelStart] != '.' {
			labelStart--
		}
		labelStart++ // Move past the dot (or to 0 if no dot found)

		// Now we have a label from domain[labelStart:labelEnd]
		// Binary search for this label among the children of currIdx
		node := &t.Nodes[currIdx]
		childrenStart := int(node.ChildrenIdx)
		childrenEnd := childrenStart + int(node.ChildrenLen)

		if childrenStart >= childrenEnd {
			// No children
			return false
		}

		children := t.Children[childrenStart:childrenEnd]
		labelLen := labelEnd - labelStart

		// Binary search through children
		found := false
		left, right := 0, len(children)-1

		for left <= right {
			mid := (left + right) / 2
			childIdx := children[mid]
			child := &t.Nodes[childIdx]

			// Compare labels case-insensitively, lexicographically
			childLabelLen := int(child.LabelLen)
			minLen := labelLen
			if childLabelLen < minLen {
				minLen = childLabelLen
			}

			cmp := 0
			for i := 0; i < minLen; i++ {
				ca := domain[labelStart+i]
				cb := t.Labels[child.LabelOffset+uint32(i)]

				// Convert to lowercase if uppercase ASCII letter
				if ca >= 'A' && ca <= 'Z' {
					ca += 'a' - 'A'
				}
				if cb >= 'A' && cb <= 'Z' {
					cb += 'a' - 'A'
				}

				if ca < cb {
					cmp = -1
					break
				} else if ca > cb {
					cmp = 1
					break
				}
			}

			// If all compared bytes are equal, compare lengths
			if cmp == 0 {
				if labelLen < childLabelLen {
					cmp = -1
				} else if labelLen > childLabelLen {
					cmp = 1
				}
			}

			if cmp == 0 {
				// Match! Check if this is the last label (leftmost in original domain)
				if labelStart == 0 {
					// Exact match of the full domain
					return (child.Flags&FlagBlocked) != 0 || (child.Flags&FlagBlockSubdomains) != 0
				}

				// If this node blocks all subdomains, we can stop early
				if (child.Flags & FlagBlockSubdomains) != 0 {
					return true
				}

				// Move to next label
				currIdx = childIdx
				found = true
				break
			} else if cmp < 0 {
				right = mid - 1
			} else {
				left = mid + 1
			}
		}

		if !found {
			return false
		}

		// Move to the next label (going left in the domain string)
		pos = labelStart - 1 // Skip the dot
	}

	return false
}

// WriteTo serializes the trie to an io.Writer.
func (t *Trie) WriteTo(w io.Writer) error {
	// Write header: version, nodes count, labels size, children size, build time (int64)
	var header [4]uint32
	header[0] = TrieVersion
	header[1] = uint32(len(t.Nodes))
	header[2] = uint32(len(t.Labels))
	header[3] = uint32(len(t.Children))

	if err := binary.Write(w, binary.LittleEndian, header); err != nil {
		return err
	}

	if err := binary.Write(w, binary.LittleEndian, t.BuildTime); err != nil {
		return err
	}

	if err := binary.Write(w, binary.LittleEndian, t.Nodes); err != nil {
		return err
	}

	if _, err := w.Write(t.Labels); err != nil {
		return err
	}

	if err := binary.Write(w, binary.LittleEndian, t.Children); err != nil {
		return err
	}

	return nil
}

// ReadFrom deserializes the trie from an io.Reader.
func (t *Trie) ReadFrom(r io.Reader) error {
	var header [4]uint32
	if err := binary.Read(r, binary.LittleEndian, &header); err != nil {
		return err
	}

	if header[0] != TrieVersion {
		return fmt.Errorf("unsupported trie version: %d (expected %d)", header[0], TrieVersion)
	}

	if err := binary.Read(r, binary.LittleEndian, &t.BuildTime); err != nil {
		return err
	}

	t.Nodes = make([]Node, header[1])
	if err := binary.Read(r, binary.LittleEndian, t.Nodes); err != nil {
		return err
	}

	t.Labels = make([]byte, header[2])
	if _, err := io.ReadFull(r, t.Labels); err != nil {
		return err
	}

	t.Children = make([]uint32, header[3])
	if err := binary.Read(r, binary.LittleEndian, t.Children); err != nil {
		return err
	}

	return nil
}
