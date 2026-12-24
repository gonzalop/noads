# Deployment & Operations

This guide covers running `noads` in a container (Podman or Docker), installing it bare-metal on Linux with systemd, and using the `noads-builder` CLI tool.

## Running with Podman or Docker

A multi-stage [`Containerfile`](../Containerfile) (also symlinked as `Dockerfile`) packages CoreDNS with the `noads` plugin, the `noads-builder` tool, a default `Corefile` listening on `:8053`, and an entrypoint script that handles initial bootstrap, periodic updates, and UI rebuild requests.

Prebuilt multi-arch images (`linux/amd64`, `linux/arm64`) are published to `ghcr.io/gonzalop/noads:latest`. To build locally instead:

```bash
make container
# or: podman build -t noads .
```

### Running as a systemd service (recommended)

`install.sh` can install or switch your system to run `noads` inside a Podman container managed by systemd:

```bash
sudo ./install.sh --container
```

This sets up `/etc/systemd/system/noads-container.service`, stops any host CoreDNS service to avoid port 53 conflicts, and creates the configuration file at `/etc/coredns/noads.env`.

To switch back to bare-metal anytime:

```bash
sudo ./install.sh --bare-metal
```

To inspect your current system setup without making changes:

```bash
./install.sh --status
./install.sh --diff
```

### Running standalone with Podman or Docker

```bash
podman run -d --name noads \
  --read-only --tmpfs /run --tmpfs /tmp \
  --security-opt no-new-privileges \
  --cap-drop ALL --cap-add CHOWN,SETUID,SETGID,KILL,NET_BIND_SERVICE \
  -p 53:53/udp -p 53:53/tcp \
  -p 8053:8053 \
  -v noads-data:/var/lib/coredns/noads \
  -v noads-cache:/var/cache/noads \
  --env-file /etc/coredns/noads.env \
  ghcr.io/gonzalop/noads:latest
```

The hardening options (`--read-only` through `--cap-add`) are optional; the image also runs with the engine's defaults. The entrypoint starts as root only to give the volumes to the `noads` user (uid 10053), which existing volumes from older images need, and then runs CoreDNS and the builder as that user. CoreDNS keeps only the capability to bind port 53. The generated upstream configuration lives in `/run/noads`, so the root filesystem can be read-only. The cache volume is optional too; without it, every container start downloads the lists again.

### Container environment (`/etc/coredns/noads.env`)

```env
NOADS_PASSWORD=your-secret-password

# Primary and secondary upstreams (presets: cloudflare, quad9, google, none; or custom
# targets: an IP, or dns://, tls:// or quic:// followed by an IP or host name)
UPSTREAM_PRIMARY=cloudflare
# UPSTREAM_PRIMARY="tls://1.1.1.2 tls://1.0.0.2"
# UPSTREAM_PRIMARY_TLS_SERVERNAME="cloudflare-dns.com"

UPSTREAM_SECONDARY=quad9
# UPSTREAM_SECONDARY="tls://9.9.9.9 tls://149.112.112.112"
# UPSTREAM_SECONDARY_TLS_SERVERNAME="dns.quad9.net"

REBUILD_INTERVAL=604800    # seconds between periodic rebuilds (default: 7 days; 0 to disable)
```

The container's default `Corefile` configures:
- Encrypted upstream resolution via DNS-over-TLS (DoT) with sequential failover.
- Resilient stale-cache serving (`cache 3600 { serve_stale }`).
- Optional custom records via `/etc/coredns/hosts`, with local `NXDOMAIN` answers for unmatched private/link-local reverse DNS (RFC 6303) when forwarding to public resolvers.
- Prometheus metrics on `:9153`. `noads-container.service` publishes them on `127.0.0.1` only, since they have no authentication.
- A [query log](configuration.md#query-log) kept for 14 days (`querylog 14d`), which the web interface can pause or turn off.

## Bare-metal Linux with systemd

`contrib/systemd/` contains a service and timer that rebuild `/var/lib/coredns/noads/baddomains.bin` weekly, running as the `coredns` user. Everything lives in `/var/lib/coredns/noads`, owned by `coredns`:

- `baddomains.bin`: the compiled downloaded lists.
- `lists/<id>.domains`, `allow.domains`, `custom.hosts`: your own lists and local DNS overrides, read directly by CoreDNS (see [Your own lists](configuration.md#your-own-lists)).
- `sources.json`: the named lists, which sources are disabled or paused (and until when), their schedules, and the clients they apply to. If it cannot be read or parsed, it is moved to `sources.json.bad` and never written over: fix it and rename it back, then reload.
- `blocklists.json`: the lists to download, edited from the web UI (see `-lists`).
- `last-build.json`: the result of the last build (see `-status`).
- `rebuild.request`: touching this file starts a rebuild through `noads-builder.path`, so anything running as `coredns` can request one without root (`touch /var/lib/coredns/noads/rebuild.request`). A request made while a build is running does not start another one.

### Installing from a release tarball

Download a tarball from [GitHub Releases](https://github.com/gonzalop/noads/releases) (or build one with `make dist` into `dist/noads-<version>-<os>-<arch>.tar.gz`). On the target machine:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt   # optional: verify release checksum
tar xzf noads-*.tar.gz && cd noads-*/
./install.sh --diff                            # optional: show what would change
sudo ./install.sh                              # installs coredns, builder, units and default Corefile
sudo systemctl enable --now noads-builder.timer
sudo systemctl enable --now noads-builder.path # optional: rebuild on request
sudo systemctl start noads-builder.service     # optional: build once now
sudo systemctl restart coredns.service
```

`install.sh` installs both binaries to `/usr/local/bin`, installs `coredns.service` and `noads-builder` units, sets up default `/etc/coredns/Corefile` and `/etc/coredns/hosts` if missing, starts the builder units, and creates an empty `rebuild.request` so the first rebuild request is not missed. It overwrites the units on every run, so put local changes (extra `-url` flags, different paths) in a drop-in with `systemctl edit noads-builder.service` instead of editing the unit (to override `ExecStart`, add an empty `ExecStart=` line before the new one). Combine it with `reload` in the `Corefile` so CoreDNS picks up new builds without a restart.

### Port 53 conflicts (`systemd-resolved`)

On Ubuntu, Debian, and Fedora, `systemd-resolved` often binds port 53 (`127.0.0.53:53`), which prevents CoreDNS or the container from starting. If port 53 is already in use, disable the stub listener in `/etc/systemd/resolved.conf` (or a drop-in under `/etc/systemd/resolved.conf.d/`):

```ini
[Resolve]
DNSStubListener=no
```

Then restart `systemd-resolved` (`sudo systemctl restart systemd-resolved`) and update `/etc/resolv.conf` if needed.

### Uninstalling

```bash
sudo ./install.sh --uninstall
```

This stops and disables the `noads` systemd units and removes `/usr/local/bin/coredns`, `/usr/local/bin/noads-builder`, and the unit files, while keeping `/etc/coredns` and `/var/lib/coredns/noads` intact. Remove those directories manually if you no longer need your lists or configuration.

## Builder Tool (`noads-builder`)

A Go-based builder tool is provided in `cmd/builder` to fetch blocklists and compile them into the binary Trie format.

```bash
go run cmd/builder/main.go
# or build the binary:
make builder
./cmd/builder/builder
```

This creates `baddomains.bin`, which you place in the directory configured in your `Corefile`.

### Flags

- `-o <path>`: output file (default `baddomains.bin`). Written atomically (temp file + rename) with mode `0644`.
- `-lists <path>`: a `blocklists.json` with the lists to download (normally edited from the web UI). If the file exists it is used and `-url` is ignored; if it does not, `-url` or the built-in defaults are used. Format: `{"lists": [{"url": "https://…", "name": "optional", "disabled": false}]}`.
- `-url <url>`: blocklist to download. Repeat for several lists. If given, replaces the built-in default lists.
- `-extra <path>`: also compile the domains in this file into the output (default: none).
- `-allow <path>`: exempt the domains in this file, in the same format (default: none). An allowed domain wins over every list: `cdn.example.com` is unblocked even if a list has `*.example.com`, and `*.example.com` in the allowlist unblocks `example.com` and all its subdomains.
- `-status <path>`: write a JSON summary of the run (`version`, `started`, `finished`, `ok`, `error`, `entries`, `allowed`, `nodes`, `config`, and per list in `lists`: `url`, `entries`, `status`, `error`) to this file, atomically. Written whether the build succeeds or fails.
- `-cache <dir>`: download cache directory (default `tmp/cache`). Unchanged lists are not downloaded again: the builder sends back the server's `ETag` and `Last-Modified` (servers that get both use the ETag), and on "not modified" reuses the cached copy.
- `-version`: print the version and exit.

The `noads` plugin reads its named lists and `allow.domains` itself, so the provided systemd units do not pass `-extra` or `-allow`; baking the lists in would stop the plugin from pausing or turning them off. Use these flags only when the output is used without the plugin. For both, a missing file is skipped and a file that exists but cannot be read fails the build.

If a list fails to download or cannot be parsed (say, a web page served instead of the list), the builder keeps its cached copy from the last successful download and reports it as `stale`. If there is no valid cached copy, the builder exits with an error and leaves the existing output file untouched.

### List format and text-file fallback

Lines are read like a hosts file: a domain or `*.domain`, `0.0.0.0`/`127.0.0.1` followed by one or more domains, or `||domain^`, which like `*.domain` covers the domain and its subdomains. Text after `#` is a comment, as are lines starting with `!`. Anything that is not a valid host name (only letters, digits, `-` and `_` in each label) is skipped.

Without `baddomains.bin`, `noads` falls back to loading `.txt` files from the blocklist directory (for example `/var/lib/coredns/noads/ads.txt`), using the same line format. Text files are only read when `baddomains.bin` is missing or unreadable; named lists and `allow.domains` apply either way.
