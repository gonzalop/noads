package trie

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

const (
	FlagBlocked         uint8 = 1 << 0
	FlagBlockSubdomains uint8 = 1 << 1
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
// domain should be a dot-separated string, e.g., "example.com."
func (t *Trie) Search(domain string) bool {
	if len(t.Nodes) == 0 {
		return false
	}

	domain = strings.ToLower(domain)
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return false
	}

	labels := strings.Split(domain, ".")
	// Reverse labels for TLD-first traversal
	for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
		labels[i], labels[j] = labels[j], labels[i]
	}

	currIdx := uint32(0) // Root is always first node or we have a dummy root
	
	// We'll use a dummy root at index 0 to simplify child/sibling logic if needed,
	// but let's assume the first level of nodes (TLDs) are siblings starting at index 0.
	// Actually, a dummy root is cleaner.
	
	for i, label := range labels {
		found := false
		childIdx := t.Nodes[currIdx].FirstChild
		
		for childIdx != 0 {
			child := &t.Nodes[childIdx]
			childLabel := t.Labels[child.LabelOffset : child.LabelOffset+uint32(child.LabelLen)]
			
			if string(childLabel) == label {
				// Match!
				if i == len(labels)-1 {
					// Exact match of the full domain
					return (child.Flags & FlagBlocked) != 0 || (child.Flags & FlagBlockSubdomains) != 0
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
			childIdx = child.NextSibling
		}
		
		if !found {
			return false
		}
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