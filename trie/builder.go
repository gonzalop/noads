package trie

import (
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
	domain = strings.ToLower(domain)
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return
	}

	blockSubdomains := false
	if strings.HasPrefix(domain, "*.") {
		blockSubdomains = true
		domain = domain[2:]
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
	}
}

// Build compacts the tree into a Trie.
func (b *Builder) Build() *Trie {
	t := &Trie{
		Nodes:     []Node{{}}, // Index 0 is dummy root
		Labels:    []byte{},
		BuildTime: time.Now().Unix(),
	}

	b.pack(b.root, 0, t)
	return t
}

func (b *Builder) pack(bn *builderNode, nodeIdx uint32, t *Trie) {
	if len(bn.children) == 0 {
		return
	}

	// Sort labels for deterministic output and potential future optimizations
	labels := make([]string, 0, len(bn.children))
	for l := range bn.children {
		labels = append(labels, l)
	}
	sort.Strings(labels)

	var prevSiblingIdx uint32
	for i, label := range labels {
		childBN := bn.children[label]
		
		childIdx := uint32(len(t.Nodes))
		t.Nodes = append(t.Nodes, Node{
			LabelOffset: uint32(len(t.Labels)),
			LabelLen:    uint8(len(label)),
			Flags:       childBN.flags,
		})
		t.Labels = append(t.Labels, []byte(label)...)

		if i == 0 {
			t.Nodes[nodeIdx].FirstChild = childIdx
		} else {
			t.Nodes[prevSiblingIdx].NextSibling = childIdx
		}
		prevSiblingIdx = childIdx
	}

	// Recursively pack children
	childIndices := make([]uint32, len(labels))
	childIdx := t.Nodes[nodeIdx].FirstChild
	for i := 0; i < len(labels); i++ {
		childIndices[i] = childIdx
		childIdx = t.Nodes[childIdx].NextSibling
	}

	for i, label := range labels {
		b.pack(bn.children[label], childIndices[i], t)
	}
}
