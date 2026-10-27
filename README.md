# noads - A CoreDNS ad-blocking plugin

`noads` is a CoreDNS plugin that blocks DNS queries for ad-serving domains by resolving them to a non-routable address. It uses an efficient packed Trie data structure for fast lookups and low memory overhead.

## Features

-   **Fast Lookups**: Uses a packed Trie structure for O(L) lookup time where L is the number of labels.
-   **Wildcard Support**: Ability to block a domain and all its subdomains using `*.domain.com`.
-   **Allowlist**: Domains in `allow.domains` are never blocked, even below a wildcard block.
-   **Web Interface**: Optional local admin page to edit your block and allow lists, rebuild, pause blocking and see recent blocks.
-   **Binary Format**: Supports loading a pre-compiled binary blocklist for near-instant startup.
-   **Metrics**: Prometheus metrics for blocked and refused requests.
-   **Weekly Rebuilds**: systemd units to rebuild the blocklist on a timer or on request.

## How it works

`noads` can load domains from:
1.  A pre-compiled binary file named `baddomains.bin` in the specified directory.
2.  Text files (`.txt`) in the same directory (fallback).

## Builder Tool

A Go-based builder tool is provided in `cmd/builder` to fetch blocklists and compile them into the binary Trie format.

To use the builder:
1.  Optionally, put your own domains to block in `extra.domains` and domains never to block in `allow.domains`, in the project root or the `noads` directory.
2.  Run the builder:
    ```bash
    go run cmd/builder/main.go
    # or build the binary:
    make builder
    ./cmd/builder/builder
    ```
3.  This will create `baddomains.bin`, which you should place in the directory configured in your `Corefile`.

Flags:

-   `-o <path>`: output file (default `baddomains.bin`). It is written atomically (temp file + rename) with mode `0644`.
-   `-url <url>`: blocklist to download. Repeat for several lists. If given, it replaces the built-in default lists.
-   `-extra <path>`: file with extra domains (default `extra.domains`, or `../extra.domains`). A missing file is skipped; a file that exists but cannot be read fails the build.
-   `-allow <path>`: file with domains never to block (default `allow.domains`, or `../allow.domains`), in the same format. An allowed domain wins over every list, including `extra.domains`: `cdn.example.com` is unblocked even if a list has `*.example.com`, and `*.example.com` in the allowlist unblocks `example.com` and all its subdomains. A missing file is skipped; a file that exists but cannot be read fails the build.
-   `-status <path>`: write a JSON summary of the run (`version`, `started`, `finished`, `ok`, `error`, `entries`, `allowed`, `nodes`) to this file, atomically. It is written whether the build succeeds or fails.
-   `-cache <dir>`: download cache directory (default `tmp/cache`). Uses ETags to avoid re-downloading unchanged lists.
-   `-version`: print the version and exit.

If any list fails to download or parse, the builder exits with an error and leaves the existing output file untouched.

### Weekly rebuild with systemd

`contrib/systemd/` contains a service and timer that rebuild `/var/lib/coredns/noads/baddomains.bin` weekly, running as the `coredns` user. Everything lives in `/var/lib/coredns/noads`, owned by `coredns`:

-   `baddomains.bin`: the compiled blocklist.
-   `allow.domains`: domains never to block, one per line (optional).
-   `extra.domains`: your own domains to block, one per line (optional). Older installs kept it in `/etc/coredns/noads`; `install.sh` copies it over once.
-   `last-build.json`: the result of the last build (see `-status`).
-   `rebuild.request`: touching this file starts a rebuild through `noads-builder.path`, so anything running as `coredns` can request one without root (`touch /var/lib/coredns/noads/rebuild.request`). A request made while a build is running does not start another one.

`make dist` packages the builder binary, both units and an install script into `dist/noads-builder-<version>.tar.gz`. On the target machine:

```bash
tar xzf noads-builder-*.tar.gz && cd noads-builder-*/
./install.sh --diff                     # optional: show what would change
sudo ./install.sh                       # installs binary and units, runs daemon-reload
sudo systemctl enable --now noads-builder.timer
sudo systemctl enable --now noads-builder.path   # optional: rebuild on request
sudo systemctl start noads-builder.service   # optional: build once now
```

`install.sh` overwrites the units on every run, so put local changes (extra `-url` flags, different paths) in a drop-in with `systemctl edit noads-builder.service` instead of editing the unit (to override `ExecStart`, add an empty `ExecStart=` line before the new one). Combine it with `reload` in the `Corefile` (see below) so CoreDNS picks up the new file without a restart.

## Configuration

To use `noads`, you need to add it to the `plugin.cfg` file in the CoreDNS source code, and then recompile CoreDNS.

1.  Add `noads:github.com/gonzalop/noads` to `plugin.cfg`.
2.  Run `go generate` to regenerate the plugin list.
3.  Run `make` to build the `coredns` binary.

In your `Corefile`, configure the plugin as follows:

```
. {
    noads [/path/to/blocklists] [log] {
        reload <duration>
        ui [address]
    }
    # other plugins
}
```

-   `</path/to/blocklists>` is the directory containing your blocklist files. If not provided, it defaults to `/var/lib/coredns/noads`. If specified, it must be an absolute path.
-   `log` is an optional parameter that enables verbose logging for blocked domains.
-   `reload <duration>` is an optional parameter that specifies how often to check the blocklist files for changes. The duration should be a valid Go duration string (e.g., "30s", "5m", "1h"). The blocklist is reloaded only if `baddomains.bin` or a `.txt` file was added, removed or modified (by size and modification time), so short intervals are cheap. If not specified, the blocklist is only loaded at startup.
-   `ui [address]` starts a web interface, by default on `127.0.0.1:8053`. See below.

### Web interface

With `ui` set, CoreDNS serves a small admin page at `http://<address>/`. From it you can:

-   see when the blocklist was built and loaded, and how the last build went (from `last-build.json`);
-   edit `allow.domains` and `extra.domains`; lines are checked with the builder's rules before saving, and a save is refused if someone else changed the file in the meantime;
-   request a rebuild (by touching `rebuild.request`, so `noads-builder.path` must be enabled);
-   pause blocking for a few minutes, up to 24 hours. A pause is not saved and ends if CoreDNS restarts;
-   check whether a domain is blocked, and whether your lists mention it;
-   see the last 200 blocked queries, kept only in memory, and add any of them to the allowlist with one click.

The UI reads and writes files in the blocklist directory, so it must be the one the builder uses (`/var/lib/coredns/noads` with the provided units), and `coredns` must be able to write to it. Combine it with `reload` so rebuilt lists are picked up.

There is no login. Anyone who can reach the address can change your blocklist and pause blocking, so keep the default loopback address (use an SSH tunnel to reach it remotely) unless you trust your network; CoreDNS logs a warning when it listens elsewhere. Requests must name the server by IP address, `localhost` or the machine's hostname, which stops DNS rebinding attacks, and changes sent from other websites are refused.

Example:

```
. {
    noads {
        reload 1m
        ui
    }
    forward . 1.1.1.1
}
```

## Metrics

`noads` exposes the following Prometheus metrics:

-   `coredns_noads_blocked_count_total`: The total number of blocked requests.
-   `coredns_noads_refused_count_total{qclass,qtype}`: The total number of refused requests (blocked names queried with a type other than A/AAAA).
-   `coredns_noads_last_update_time_seconds`: Unix time of the last blocklist load.

Queries let through while blocking is paused are not counted.

## Usage

The usual setup is the builder writing `baddomains.bin` (see above). Without it, `noads` loads text files instead: create a directory and populate it with text files containing the domains you want to block, one domain per line. For example:

`/var/lib/coredns/noads/ads.txt`:
```
ad.doubleclick.net
ads.google.com
...
```

Text files are a fallback: they are only read when `baddomains.bin` is missing or unreadable, and `allow.domains` does not apply to them.

## Building and Testing

Common tasks are managed via `Makefile`:

```bash
# Run tests with race detection and atomic coverage
make test

# Check code formatting
make fmt

# Build builder tool
make builder

# Run benchmarks
make benchmark
```

## Data Structure

`noads` uses a highly optimized **Packed Trie** designed for minimum memory footprint and cache-friendly lookups.

### Memory Layout
The entire trie is stored in two flat arrays:
1.  **Nodes**: A slice of 12-byte fixed-size structs.
2.  **Labels**: A single byte slice containing all domain labels (e.g., "com", "google", "ads").

### Node Structure (12 bytes)
Each node is bit-packed to fit into exactly 12 bytes to maximize cache locality:
-   **LabelOffset (4 bytes)**: Starting position of the label string in the global Labels array.
-   **FirstChildIdx (4 bytes)**: Index in the Nodes array where this node's children start.
-   **PackedInfo (4 bytes)**: A bit-field containing:
    -   `ChildrenLen` (24 bits): Support for up to 16.7 million children per node.
    -   `LabelLen` (6 bits): Length of the label string (max 63 chars, per DNS spec).
    -   `Flags` (2 bits): Status flags (`FlagBlocked` and `FlagBlockSubdomains`).

### Allowlist exceptions
A node that blocks its subdomains normally has no children. When the allowlist exempts names below it, the builder keeps only the nodes leading to those exceptions, and the flags of nodes below a blocking ancestor change meaning: `01` means "allowed, subdomains still blocked", `11` means "allowed with all subdomains", and `00` is just a path. Outside a blocked subtree, `10` means "subdomains blocked, the name itself allowed". The file version did not change: older plugins read new files and simply ignore the allowlist.

### Optimizations
-   **Contiguous Children**: All children of a parent node are stored consecutively in the Nodes array. This allows the parent to point to them using a single `FirstChildIdx` and `ChildrenLen`, eliminating the need for a separate indirection table or pointers.
-   **Binary Search**: Since children are sorted alphabetically during the build phase, lookups within a node's children use an allocation-free binary search.
-   **Pointer-Free**: The structure uses array indices instead of pointers, making it trivial to serialize/deserialize and significantly reducing pressure on the Go Garbage Collector.
-   **Right-to-Left Search**: DNS queries are parsed from right to left (TLD first) to match the Trie's hierarchical structure, allowing for early exit on non-blocked TLDs.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
