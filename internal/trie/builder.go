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
	// labelBytes is the label data of all nodes created, before
	// deduplication: an upper bound on the packed Labels size.
	labelBytes int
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
	hasUpper := false
	for i := 0; i < len(domain); i++ {
		if domain[i] >= 'A' && domain[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if hasUpper {
		domain = strings.ToLower(domain)
	}
	domain = strings.TrimSuffix(domain, ".")
	if len(domain) > 253 {
		return nil, false, fmt.Errorf("domain too long (%d > 253)", len(domain))
	}

	wildcard := false
	if strings.HasPrefix(domain, "*.") {
		wildcard = true
		domain = domain[2:]
	}
	if domain == "" || strings.HasSuffix(domain, ".") {
		return nil, false, fmt.Errorf("empty label in domain %q", domain)
	}

	numLabels := 1
	for i := 0; i < len(domain); i++ {
		if domain[i] == '.' {
			numLabels++
		}
	}
	labels := make([]string, 0, numLabels)
	pos := 0
	for pos < len(domain) {
		nextDot := strings.IndexByte(domain[pos:], '.')
		var l string
		if nextDot < 0 {
			l = domain[pos:]
			pos = len(domain)
		} else {
			l = domain[pos : pos+nextDot]
			pos += nextDot + 1
		}
		if len(l) > 63 {
			return nil, false, fmt.Errorf("label %q too long (%d > 63)", l, len(l))
		}
		if len(l) == 0 {
			return nil, false, fmt.Errorf("empty label in domain %q", domain)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return nil, false, fmt.Errorf("invalid character %q in domain %q", c, domain)
			}
		}
		labels = append(labels, l)
	}
	return labels, wildcard, nil
}

// node validates domain and returns its node, creating the path to it.
func (b *Builder) node(domain string) (*builderNode, bool, error) {
	if b.root == nil {
		panic("trie: Builder cannot be reused after Build")
	}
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
			if b.labelBytes+len(label) > maxLabelBytes {
				return nil, false, fmt.Errorf("too many names (label data over %d bytes)", maxLabelBytes)
			}
			b.labelBytes += len(label)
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

// Build compacts the tree into a Trie, laying the nodes out level by level
// so that each node's children are contiguous and directly follow the
// previous node's (see node). It consumes the builder: calling Add, Allow,
// or Build again after Build panics.
func (b *Builder) Build() *Trie {
	if b.root == nil {
		panic("trie: Builder cannot be reused after Build")
	}
	totalNodes := 1 // index 0 is dummy root
	for label, child := range b.root.children {
		keep, count := b.resolve(child, false)
		if !keep {
			delete(b.root.children, label)
		} else {
			totalNodes += count
		}
	}

	labelCap := b.labelBytes
	if labelCap > maxLabelBytes {
		labelCap = maxLabelBytes
	}
	t := &Trie{
		nodes:     make([]node, 1, totalNodes),
		labels:    make([]byte, 0, labelCap),
		BuildTime: time.Now().Unix(),
	}
	b.pack(t, totalNodes)
	b.root = nil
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
// wildcard. It reports whether bn must be kept and how many nodes are in its subtree.
func (b *Builder) resolve(bn *builderNode, inBlocked bool) (bool, int) {
	f := bn.flags
	childInBlocked := inBlocked
	var out uint8
	switch {
	case f&allowSubtree != 0:
		if !inBlocked {
			return false, 0 // nothing at or below bn is blocked
		}
		bn.flags = FlagBlocked | FlagBlockSubdomains
		bn.children = nil
		return true, 1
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
	childCount := 0
	for label, child := range bn.children {
		keep, c := b.resolve(child, childInBlocked)
		if !keep {
			delete(bn.children, label)
		} else {
			childCount += c
		}
	}
	bn.flags = out
	if out != 0 || len(bn.children) > 0 {
		return true, 1 + childCount
	}
	return false, 0
}

// pack fills t breadth first: queue[i] is the builder node for t.nodes[i],
// so appending a node's children to both keeps them in step. Children are
// sorted for binary search, and identical labels share their bytes in
// t.labels.
func (b *Builder) pack(t *Trie, totalNodes int) {
	queue := make([]*builderNode, 1, totalNodes)
	queue[0] = b.root
	labelOffsets := make(map[string]uint32, totalNodes)
	var labels []string
	for i := 0; i < len(queue); i++ {
		bn := queue[i]
		queue[i] = nil // done with it
		t.nodes[i].ChildInfo |= uint32(len(t.nodes)) << 2

		labels = labels[:0]
		for l := range bn.children {
			labels = append(labels, l)
		}
		slices.Sort(labels)
		for _, label := range labels {
			child := bn.children[label]
			offset, ok := labelOffsets[label]
			if !ok {
				offset = uint32(len(t.labels))
				labelOffsets[label] = offset
				t.labels = append(t.labels, label...)
			}
			t.nodes = append(t.nodes, node{
				ChildInfo: uint32(child.flags),
				LabelInfo: offset<<6 | uint32(len(label)),
			})
			queue = append(queue, child)
		}
	}
}
