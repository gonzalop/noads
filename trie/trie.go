package trie

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	FlagBlocked         uint8  = 1 << 0
	FlagBlockSubdomains uint8  = 1 << 1
	TrieVersion         uint32 = 1
)

// Node represents a node in the packed trie.
type Node struct {
	LabelOffset uint32
	LabelLen    uint8
	Flags       uint8
	FirstChild  uint32
	NextSibling uint32
}

// Trie is the packed representation of the domain blocklist.
type Trie struct {
	Nodes     []Node
	Labels    []byte
	BuildTime int64
}

// Search checks if a domain is blocked.
// domain should be a dot-separated string, e.g., "example.com." or "example.com"
// This implementation is allocation-free, scanning the domain right-to-left.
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
		// Search for this label among the children of currIdx
		found := false
		childIdx := t.Nodes[currIdx].FirstChild
		labelLen := labelEnd - labelStart

		for childIdx != 0 {
			child := &t.Nodes[childIdx]

			// Compare labels case-insensitively using direct index access (no slice creation)
			if int(child.LabelLen) == labelLen {
				match := true
				for i := 0; i < labelLen; i++ {
					ca := domain[labelStart+i]
					cb := t.Labels[child.LabelOffset+uint32(i)]

					// Convert to lowercase if uppercase ASCII letter
					if ca >= 'A' && ca <= 'Z' {
						ca += 'a' - 'A'
					}
					if cb >= 'A' && cb <= 'Z' {
						cb += 'a' - 'A'
					}

					if ca != cb {
						match = false
						break
					}
				}

				if match {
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
				}
			}
			childIdx = child.NextSibling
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
	// Write header: version, nodes count, labels size, build time (int64)
	var header [3]uint32
	header[0] = TrieVersion
	header[1] = uint32(len(t.Nodes))
	header[2] = uint32(len(t.Labels))

	if err := binary.Write(w, binary.LittleEndian, header); err != nil {
		return err
	}

	if err := binary.Write(w, binary.LittleEndian, t.BuildTime); err != nil {
		return err
	}

	if err := binary.Write(w, binary.LittleEndian, t.Nodes); err != nil {
		return err
	}

	_, err := w.Write(t.Labels)
	return err
}

// ReadFrom deserializes the trie from an io.Reader.
func (t *Trie) ReadFrom(r io.Reader) error {
	var header [3]uint32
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
	_, err := io.ReadFull(r, t.Labels)
	return err
}
