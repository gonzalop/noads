# Architecture & Data Structure

## How `noads` Works

`noads` loads domains from:
1. A pre-compiled binary file named `baddomains.bin` in the configured directory.
2. Text files (`.txt`) in the same directory (fallback when `baddomains.bin` is missing or unreadable).

If `baddomains.bin` is present but cannot be read on a reload, the lists already loaded are kept and the load is retried at the next `reload` check.

### CNAME Inspection

A query that is not blocked is passed upstream, and its answer is inspected before returning to the client: if any CNAME in the answer points to a blocked name, the client receives the blocked response for the originally queried name instead.

The allowlist applies to both ends: an allowed CNAME target is not blocked, and a query for an allowed name is never inspected, so allowing `metrics.shop.com` lets it through wherever it points. The query log and Recently blocked tab record these as `metrics.shop.com via CNAME shop.tracker.net`, and they count towards the source that lists the target.

### No Bypass Signals

`noads` answers `NXDOMAIN` for `use-application-dns.net` (so Firefox does not automatically turn on DNS-over-HTTPS) and for `mask.icloud.com` / `mask-h2.icloud.com` (so Apple devices turn off iCloud Private Relay on this network). Add any of these names to `allow.domains` to let them through.

## Packed Trie Data Structure

`noads` uses a **Packed Trie** (`internal/trie`) designed for minimum memory footprint and cache-friendly O(L) lookups (where L is the number of DNS labels).

### Memory Layout

The entire trie is stored in two flat arrays:
1. **Nodes**: a slice of 8-byte fixed-size structs, laid out level by level (breadth first).
2. **Labels**: a single byte slice containing all domain labels (e.g., `"com"`, `"google"`, `"ads"`).

### Node Structure (8 bytes)

Each node is bit-packed into two 32-bit words:
- **ChildInfo**:
  - `FirstChildIdx` (30 bits): index in the Nodes array where this node's children start.
  - `Flags` (2 bits): status flags (`FlagBlocked` and `FlagBlockSubdomains`).
- **LabelInfo**:
  - `LabelOffset` (26 bits): starting position of the label in the Labels array (up to 64 MB of labels).
  - `LabelLen` (6 bits): length of the label string (max 63 chars, per DNS spec).

No child count is stored: because nodes are laid out level by level, a node's children end where the next node's children start.

### Allowlist Exceptions

This applies to files built with the builder's `-allow` flag; the plugin keeps `allow.domains` in a separate trie instead. A node that blocks its subdomains normally has no children. When the allowlist exempts names below it, the builder keeps only the nodes leading to those exceptions, and the flags of nodes below a blocking ancestor change meaning:
- `01`: allowed, subdomains still blocked.
- `11`: allowed with all subdomains.
- `00`: path node only.

Outside a blocked subtree, `10` means "subdomains blocked, the name itself allowed". The binary file version did not change: older plugins read new files and ignore the allowlist.

### Optimizations

- **Contiguous children**: all children of a parent node are stored consecutively in the Nodes array, avoiding indirection tables or pointers and keeping top levels close together in cache.
- **Binary search**: children are sorted alphabetically during build, enabling allocation-free binary search per label.
- **Label deduplication**: identical labels across branches (e.g., `"ads"`, `"analytics"`, `"cdn"`) share offsets in the global `Labels` byte slice, reducing string storage by ~15% and improving cache locality without wire-format changes.
- **Pointer-free**: array indices make serialization/deserialization trivial and eliminate Go GC scanning overhead.
- **Right-to-left search**: DNS queries are parsed from right to left (TLD first) to match the Trie's hierarchical structure and exit early on non-blocked TLDs.
