package trie

import (
	"fmt"
	"sort"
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
func (b *Builder) Add(domain string) {
	originalDomain := domain
	domain = strings.ToLower(domain)
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return
	}

	blockSubdomains := false
	if strings.HasPrefix(domain, "*.") {
		blockSubdomains = true
		domain = domain[2:]
		// Debug output for wildcards
		if strings.Contains(domain, "bend") {
			fmt.Printf("DEBUG: Adding wildcard domain: %q -> %q (blockSubdomains=%v)\n",
				originalDomain, domain, blockSubdomains)
		}
	}

	labels := strings.Split(domain, ".")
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
		// Debug output
		if strings.Contains(originalDomain, "bend") {
			fmt.Printf("DEBUG: Set FlagBlockSubdomains on node for %q (flags=%d)\n",
				originalDomain, curr.flags)
		}
	}
}

// Build compacts the tree into a Trie.
func (b *Builder) Build() *Trie {
	t := &Trie{
		Nodes:     []Node{{}}, // Index 0 is dummy root
		Labels:    []byte{},
		Children:  []uint32{},
		BuildTime: time.Now().Unix(),
	}

	b.pack(b.root, 0, t)
	return t
}

func (b *Builder) pack(bn *builderNode, nodeIdx uint32, t *Trie) {
	if len(bn.children) == 0 {
		return
	}

	// Sort labels for deterministic output and binary search
	labels := make([]string, 0, len(bn.children))
	for l := range bn.children {
		labels = append(labels, l)
	}
	sort.Strings(labels)

	// Store the starting index for this node's children
	childrenStart := uint32(len(t.Children))

	// Create all child nodes and store their indices
	childIndices := make([]uint32, len(labels))
	for i, label := range labels {
		childBN := bn.children[label]

		childIdx := uint32(len(t.Nodes))
		childIndices[i] = childIdx

		t.Nodes = append(t.Nodes, Node{
			LabelOffset: uint32(len(t.Labels)),
			LabelLen:    uint8(len(label)),
			Flags:       childBN.flags,
			// ChildrenIdx and ChildrenLen will be set during recursive pack
		})
		t.Labels = append(t.Labels, []byte(label)...)

		// Add child index to the Children array
		t.Children = append(t.Children, childIdx)
	}

	// Update parent node with children info
	t.Nodes[nodeIdx].ChildrenIdx = childrenStart
	t.Nodes[nodeIdx].ChildrenLen = uint32(len(labels))

	// Recursively pack children
	for i, label := range labels {
		b.pack(bn.children[label], childIndices[i], t)
	}
}
