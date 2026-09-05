package trie

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

type builderNode struct {
	label    string
	flags    uint8
	children map[string]*builderNode
}

// Builder helps create a packed Trie from a list of domains.
type Builder struct {
	root *builderNode
}

func NewBuilder() *Builder {
	return &Builder{
		root: &builderNode{
			children: make(map[string]*builderNode),
		},
	}
}

// Add adds a domain to the trie.
// domain can start with "*." to indicate blocking all subdomains.
// It returns an error if the domain is invalid.
func (b *Builder) Add(domain string) error {
	domain = strings.ToLower(domain)
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return fmt.Errorf("empty domain")
	}

	if len(domain) > 253 {
		return fmt.Errorf("domain too long (%d > 253)", len(domain))
	}

	blockSubdomains := false
	if strings.HasPrefix(domain, "*.") {
		blockSubdomains = true
		domain = domain[2:]
	}

	labels := strings.Split(domain, ".")
	// Validate label lengths (DNS limit is 63)
	for _, l := range labels {
		if len(l) > 63 {
			return fmt.Errorf("label %q too long (%d > 63)", l, len(l))
		}
		if len(l) == 0 {
			return fmt.Errorf("empty label in domain %q", domain)
		}
	}

	curr := b.root
	// Reverse labels
	for i := len(labels) - 1; i >= 0; i-- {
		label := labels[i]
		next, ok := curr.children[label]
		if !ok {
			next = &builderNode{
				label:    label,
				children: make(map[string]*builderNode),
			}
			curr.children[label] = next
		}
		curr = next
	}

	curr.flags |= FlagBlocked
	if blockSubdomains {
		curr.flags |= FlagBlockSubdomains
	}
	return nil
}

// Build compacts the tree into a Trie using a recursive packing strategy
// that ensures all children of a node are stored contiguously in the final Nodes array.
// This layout improves cache locality and simplifies binary search during lookups.
func (b *Builder) Build() *Trie {
	b.prune(b.root)

	t := &Trie{
		Nodes:     []Node{{}}, // Index 0 is dummy root
		Labels:    []byte{},
		BuildTime: time.Now().Unix(),
	}

	b.pack(b.root, 0, t)
	return t
}

func (b *Builder) prune(bn *builderNode) {
	if (bn.flags & FlagBlockSubdomains) != 0 {
		// If this node blocks all subdomains, its children are redundant.
		bn.children = make(map[string]*builderNode)
		return
	}

	for _, child := range bn.children {
		b.prune(child)
	}
}

// pack recursively transforms the temporary builder tree into a compact linear structure.
// It pre-allocates contiguous space for children to ensure they can be accessed
// using a starting index and a length, without an indirection table.
func (b *Builder) pack(bn *builderNode, nodeIdx uint32, t *Trie) {
	if len(bn.children) == 0 {
		return
	}

	// Sort labels for deterministic output and binary search
	labels := make([]string, 0, len(bn.children))
	for l := range bn.children {
		labels = append(labels, l)
	}
	slices.Sort(labels)

	// Children of this node will start at the current end of the Nodes slice
	firstChildIdx := uint32(len(t.Nodes))
	childCount := uint32(len(labels))

	// Pre-allocate space for children in t.Nodes to ensure they are contiguous
	childIndices := make([]uint32, childCount)
	for i, label := range labels {
		childBN := bn.children[label]
		childIdx := uint32(len(t.Nodes))
		childIndices[i] = childIdx

		// PackedInfo: [ChildrenLen:24 bits][LabelLen:6 bits][Flags:2 bits]
		packedInfo := (uint32(len(label)) << 2) | uint32(childBN.flags)

		t.Nodes = append(t.Nodes, Node{
			LabelOffset: uint32(len(t.Labels)),
			PackedInfo:  packedInfo,
		})
		t.Labels = append(t.Labels, []byte(label)...)
	}

	// Update current node with its children information
	// ChildrenLen is stored in the upper 24 bits of PackedInfo
	t.Nodes[nodeIdx].FirstChildIdx = firstChildIdx
	t.Nodes[nodeIdx].PackedInfo |= (childCount << 8)

	// Recursively pack each child
	for i, label := range labels {
		b.pack(bn.children[label], childIndices[i], t)
	}
}
