# noads — A CoreDNS Ad-Blocking Plugin

`noads` is a lightweight CoreDNS plugin that blocks ads, trackers, and malicious domains using a memory-efficient packed Trie with O(L) lookups. Blocked domains resolve to `0.0.0.0` / `::` (or configurable `NXDOMAIN` / `NODATA`) with a short default TTL (10s) so pausing or unblocking reaches clients within seconds.

![Queries dashboard](docs/images/queries.png)

<details>
<summary>More Web UI screenshots</summary>

**Sources & downloaded blocklists**
![Sources and downloaded blocklists](docs/images/config-1.png)

**Per-source scheduling**
![Per-source scheduling](docs/images/scheduler.png)

**Live query log & search**
![Live query log](docs/images/querylog-logging.png)

**Protection settings & query log options**
![Protection and query log settings](docs/images/protection-query-log.png)

</details>

## Features

- **Fast & Lean**: Packed 8-byte-node Trie compiled to a binary file (`baddomains.bin`) for near-instant startup and minimal RAM.
- **Wildcards & CNAME Inspection**: Blocks `*.domain.com` and catches CNAME-cloaked trackers (`metrics.shop.com` → `shop.tracker.net`), with full allowlist support at both ends.
- **Network Protections**: DNS rebinding protection (RFC 1918 / RFC 4193), SafeSearch & YouTube Restricted Mode enforcement, and DoH / iCloud Private Relay canary signals.
- **Flexible Sources**: Downloaded lists, named block lists, `allow.domains`, and `custom.hosts` local DNS overrides—each independently pauseable, schedulable, or scoped to specific client IPs/subnets.
- **Built-in Web UI**: Manage lists, snooze domains for 15m, toggle protections, browse suggested blocklists, trigger rebuilds, backup/restore config, and inspect live query logs & stats.
- **Query Log & Prometheus Metrics**: Optional hourly gzipped JSONL query log with live filtering, CSV export, median/p95 latency, and Prometheus metrics.

## Quick Start

### Option 1: Container (Podman or Docker)

Run the prebuilt multi-arch image (`linux/amd64`, `linux/arm64`) from GHCR (DNS on `:53`, Web UI on `:8053`):

```bash
podman run -d --name noads \
  -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
  -v noads-data:/var/lib/coredns/noads \
  -v noads-cache:/var/cache/noads \
  ghcr.io/gonzalop/noads:latest
```

On first start, `noads` builds the default blocklists and prints a generated Web UI password to the container logs (`podman logs noads`). See [Deployment & Operations](docs/deployment.md) for systemd integration, hardening flags, and upstream configuration.

### Option 2: Bare-metal Linux (systemd)

Download the tarball for your architecture (`linux-amd64`, `linux-arm64`, or `linux-arm`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/gonzalop/noads/releases):

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
tar xzf noads-*-linux-*.tar.gz && cd noads-*/
./install.sh --diff        # optional: preview changes
sudo ./install.sh          # installs coredns, noads-builder, systemd units and default Corefile
sudo systemctl start noads-builder.service
sudo systemctl restart coredns.service
```

Running on Ubuntu, Debian, or Fedora with `systemd-resolved` holding port 53? See [Port 53 conflicts](docs/deployment.md#port-53-conflicts-systemd-resolved). To remove `noads`, run `sudo ./install.sh --uninstall`.

## Documentation

| Guide | What's inside |
| --- | --- |
| [Deployment & Operations](docs/deployment.md) | Podman/Docker, `noads.env` upstreams, systemd units, `install.sh`, `systemd-resolved`, uninstall, and `noads-builder` CLI |
| [Configuration, Web UI & Metrics](docs/configuration.md) | Building CoreDNS with `noads`, `Corefile` directives, custom lists & hosts, Web UI & auth, Query Log, and Prometheus metrics |
| [Architecture & Data Structure](docs/architecture.md) | Blocklist loading, CNAME inspection, canary signals, and the Packed Trie binary format |
| [Development & Releases](docs/development.md) | `Makefile` test/lint/benchmark targets, `Makefile.release`, and GitHub Actions releases |

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details. Prebuilt release tarballs and container images bundle CoreDNS, which is licensed under the Apache License 2.0 — see [LICENSE-COREDNS](LICENSE-COREDNS).
