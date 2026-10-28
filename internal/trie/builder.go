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

// Builder-only flags, resolved into the packed flags by Build.
const (
	allowSelf    uint8 = 1 << 2
	allowSubtree uint8 = 1 << 3
)

// Add adds a domain to the trie.
// domain can start with "*." to indicate blocking all subdomains.
// It returns an error if the domain is invalid.
func (b *Builder) Add(domain string) error {
	n, wildcard, err := b.node(domain)
	if err != nil {
		return err
	}
	n.flags |= FlagBlocked
	if wildcard {
		n.flags |= FlagBlockSubdomains
	}
	return nil
}

// Allow exempts a domain from blocking, whatever was or will be added.
// "*.example.com" exempts example.com and all its subdomains.
func (b *Builder) Allow(domain string) error {
	n, wildcard, err := b.node(domain)
	if err != nil {
		return err
	}
	if wildcard {
		n.flags |= allowSubtree
	} else {
		n.flags |= allowSelf
	}
	return nil
}

// ValidDomain reports whether Add would accept domain.
func ValidDomain(domain string) error {
	_, _, err := splitDomain(domain)
	return err
}

// splitDomain validates domain and returns its labels and whether it is a
// "*." wildcard.
func splitDomain(domain string) ([]string, bool, error) {
	domain = strings.ToLower(domain)
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return nil, false, fmt.Errorf("empty domain")
	}

	if len(domain) > 253 {
		return nil, false, fmt.Errorf("domain too long (%d > 253)", len(domain))
	}

	wildcard := false
	if strings.HasPrefix(domain, "*.") {
		wildcard = true
		domain = domain[2:]
	}

	labels := strings.Split(domain, ".")
	// Validate label lengths (DNS limit is 63)
	for _, l := range labels {
		if len(l) > 63 {
			return nil, false, fmt.Errorf("label %q too long (%d > 63)", l, len(l))
		}
		if len(l) == 0 {
			return nil, false, fmt.Errorf("empty label in domain %q", domain)
		}
		// Host names use letters, digits and "-"; "_" appears in service
		// names. Anything else is not a domain (HTML, URLs, junk).
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return nil, false, fmt.Errorf("invalid character %q in domain %q", c, domain)
			}
		}
	}
	return labels, wildcard, nil
}

// maxChildren is the most children a node can have: the packed count has
// 24 bits. A variable so tests can lower it.
var maxChildren = 1<<24 - 1

// node validates domain and returns its node, creating the path to it.
func (b *Builder) node(domain string) (*builderNode, bool, error) {
	labels, wildcard, err := splitDomain(domain)
	if err != nil {
		return nil, false, err
	}

	curr := b.root
	// Reverse labels
	for i := len(labels) - 1; i >= 0; i-- {
		label := labels[i]
		next, ok := curr.children[label]
		if !ok {
			if len(curr.children) >= maxChildren {
				return nil, false, fmt.Errorf("too many names under %q (limit %d)", strings.Join(labels[i+1:], "."), maxChildren)
			}
			// Leaves, most nodes, never get a children map.
			next = &builderNode{label: label}
			if curr.children == nil {
				curr.children = make(map[string]*builderNode)
			}
			curr.children[label] = next
		}
		curr = next
	}
	return curr, wildcard, nil
}

// Build compacts the tree into a Trie using a recursive packing strategy
// that ensures all children of a node are stored contiguously in the final Nodes array.
// It consumes the builder: call it only once.
// This layout improves cache locality and simplifies binary search during lookups.
func (b *Builder) Build() *Trie {
	for label, child := range b.root.children {
		if !b.resolve(child, false) {
			delete(b.root.children, label)
		}
	}

	t := &Trie{
		Nodes:     []Node{{}}, // Index 0 is dummy root
		Labels:    []byte{},
		BuildTime: time.Now().Unix(),
	}

	labelOffsets := make(map[string]uint32)
	b.pack(b.root, 0, t, labelOffsets)
	return t
}

// resolve applies the allowlist and turns the builder flags into the two
// packed flag bits, whose meaning depends on whether an ancestor blocks its
// subdomains (see Search):
//
//	outside a blocked subtree     inside one (exceptions)
//	00 no entry                   00 blocked, path to exceptions only
//	01 blocked                    01 allowed, subdomains still blocked
//	10 subdomains blocked only    10 (unused)
//	11 blocked with subdomains    11 allowed with all subdomains
//
// Outside a blocked subtree, 10 was never written before allowlists, so old
// readers treat a new trie as if the allowlist were empty. Nodes that end up
// with no meaning are removed, which also drops redundant entries below a
// wildcard. It reports whether bn must be kept.
func (b *Builder) resolve(bn *builderNode, inBlocked bool) bool {
	f := bn.flags
	childInBlocked := inBlocked
	var out uint8
	switch {
	case f&allowSubtree != 0:
		if !inBlocked {
			return false // nothing at or below bn is blocked
		}
		bn.flags = FlagBlocked | FlagBlockSubdomains
		bn.children = nil
		return true
	case inBlocked:
		if f&allowSelf != 0 {
			out = FlagBlocked
		}
	default:
		if f&FlagBlocked != 0 && f&allowSelf == 0 {
			out |= FlagBlocked
		}
		if f&FlagBlockSubdomains != 0 {
			out |= FlagBlockSubdomains
			childInBlocked = true
		}
	}
	for label, child := range bn.children {
		if !b.resolve(child, childInBlocked) {
			delete(bn.children, label)
		}
	}
	bn.flags = out
	return out != 0 || len(bn.children) > 0
}

// pack recursively transforms the temporary builder tree into a compact linear structure.
// It pre-allocates contiguous space for children to ensure they can be accessed
// using a starting index and a length without an indirection table, and deduplicates
// labels in the global Labels array.
func (b *Builder) pack(bn *builderNode, nodeIdx uint32, t *Trie, labelOffsets map[string]uint32) {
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

		offset, ok := labelOffsets[label]
		if !ok {
			offset = uint32(len(t.Labels))
			labelOffsets[label] = offset
			t.Labels = append(t.Labels, label...)
		}

		// PackedInfo: [ChildrenLen:24 bits][LabelLen:6 bits][Flags:2 bits]
		packedInfo := (uint32(len(label)) << 2) | uint32(childBN.flags)

		t.Nodes = append(t.Nodes, Node{
			LabelOffset: offset,
			PackedInfo:  packedInfo,
		})
	}

	// Update current node with its children information
	// ChildrenLen is stored in the upper 24 bits of PackedInfo
	t.Nodes[nodeIdx].FirstChildIdx = firstChildIdx
	t.Nodes[nodeIdx].PackedInfo |= (childCount << 8)

	// Recursively pack each child
	for i, label := range labels {
		b.pack(bn.children[label], childIndices[i], t, labelOffsets)
	}
}
