# noads - A CoreDNS ad-blocking plugin

`noads` is a CoreDNS plugin that blocks DNS queries for ad-serving domains by resolving them to a non-routable address. Blocked answers have a default TTL of 10 seconds (configurable), so pausing or unblocking a domain reaches clients that cached the answer within seconds. It uses an efficient packed Trie data structure for fast lookups and low memory overhead.

## Features

-   **Fast Lookups**: Uses a packed Trie structure for O(L) lookup time where L is the number of labels.
-   **Wildcard Support**: Ability to block a domain and all its subdomains using `*.domain.com`.
-   **CNAME Inspection**: A name whose answer has a CNAME pointing to a blocked domain is blocked too, which catches trackers hidden behind a CNAME on the site's own domain (`metrics.shop.com` → `shop.tracker.net`).
-   **No Bypass**: Answers NXDOMAIN for `use-application-dns.net`, so Firefox does not turn on DNS-over-HTTPS by itself, and for `mask.icloud.com` and `mask-h2.icloud.com`, so Apple devices turn iCloud Private Relay off on this network. Either would send queries around `noads`. Add a name to `allow.domains` to let it through.
-   **DNS Rebinding Protection**: Blocks external domains from resolving to private or loopback IP addresses (RFC 1918 / RFC 4193), active by default. Authoritative local records (`hosts`, `file`), local TLDs (`.lan`, `.local`, `.home.arpa`), and allowed domains are exempt.
-   **SafeSearch & Restricted Mode**: Enforces strict SafeSearch and YouTube Restricted Mode network-wide for Google, Bing, DuckDuckGo, YouTube, and Yandex using CNAME flattening to Anycast VIPs.
-   **Configurable Block Response Modes**: Respond to blocked queries with `0.0.0.0` / `::` (default), `NXDOMAIN`, or `NODATA`.
-   **Local DNS Overrides**: Custom DNS host records in `custom.hosts`, editable directly from the web interface.
-   **Temporary Domain Snooze**: Temporarily unblock a domain for 15 minutes with automatic expiration and active snooze banner.
-   **Your Own Lists**: Named block lists ("Blocked domains", "Social Media", …) add blocks, and `allow.domains` exempts domains, even below a wildcard block. CoreDNS reads them directly, so edits apply without a rebuild.
-   **Sources**: The downloaded lists, each named list, `allow.domains`, and `custom.hosts` can each be paused, disabled, or scheduled to be active only at certain times (for example, a "Social Media" list from 21:00 to 07:00).
-   **Per-client lists**: Any source can apply only to some clients, or to everyone except some, by IP address or subnet (for example, a "Social Media" list only for the kids' tablets). Client names are resolved via PTR reverse DNS and custom hosts.
-   **Web Interface**: Local admin page to edit lists and local DNS, pause/snooze domains, toggle protections, manage blocklists, backup/restore configuration, and inspect query logs and stats.
-   **Binary Format**: Supports loading a pre-compiled binary blocklist for near-instant startup.
-   **Query Log & Analytics**: Optional query log on disk, with live 5s auto-refresh, CSV export, median and p95 response times, query type breakdown, and feed effectiveness analytics.
-   **Configuration Backup & Restore**: Download or upload a complete `.tar.gz` archive of all configuration, blocklists, and custom hosts.
-   **Metrics**: Prometheus metrics for blocked requests and query log drop counts.
-   **Weekly Rebuilds**: systemd units to rebuild the blocklist on a timer or on request.

## Quick Start

### Option 1: Container (Podman or Docker)

Run the prebuilt multi-arch image (`linux/amd64`, `linux/arm64`) from GHCR (default web UI on `:8053`, DNS on `:53`):

```bash
podman run -d --name noads \
  -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
  -v noads-data:/var/lib/coredns/noads \
  -v noads-cache:/var/cache/noads \
  ghcr.io/gonzalop/noads:latest
```

To build the image locally instead, run `make container` and use `noads:latest`. On first start, `noads` builds the default blocklists and prints a generated Web UI password to the container logs (`podman logs noads`). See [Running with Podman or Docker](#running-with-podman-or-docker) for systemd integration, hardening flags, and upstream configuration.

### Option 2: Bare-metal Linux (systemd)

Download the tarball for your architecture (`linux-amd64`, `linux-arm64`, or `linux-arm`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/gonzalop/noads/releases), verify the checksum, and run the installer:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
tar xzf noads-*-linux-*.tar.gz && cd noads-*/
./install.sh --diff        # optional: preview changes
sudo ./install.sh          # installs coredns, noads-builder, systemd units and default Corefile
sudo systemctl start noads-builder.service
sudo systemctl restart coredns.service
```

To build a tarball from source instead, run `make dist` (or `GOOS=linux GOARCH=arm64 make dist` to cross-compile).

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

## How it works

`noads` can load domains from:
1.  A pre-compiled binary file named `baddomains.bin` in the specified directory.
2.  Text files (`.txt`) in the same directory (fallback).

If `baddomains.bin` is there but cannot be read on a reload, the lists already loaded are kept and the load is retried at the next `reload` check.

### CNAME inspection

A query that is not blocked is passed on, and its answer is checked before it goes back to the client: if any CNAME in it points to a name that is blocked, the client gets the blocked answer for the name it asked for instead. The allowlist applies to both ends: an allowed CNAME target is not blocked, and a query for an allowed name is never inspected, so allowing `metrics.shop.com` lets it through wherever it points. The query log and the Recently blocked tab show these queries as `metrics.shop.com via CNAME shop.tracker.net`, and they count towards the source that lists the target.

## Builder Tool

A Go-based builder tool is provided in `cmd/builder` to fetch blocklists and compile them into the binary Trie format.

To use the builder:
1.  Run the builder:
    ```bash
    go run cmd/builder/main.go
    # or build the binary:
    make builder
    ./cmd/builder/builder
    ```
2.  This will create `baddomains.bin`, which you should place in the directory configured in your `Corefile`.

Flags:

-   `-o <path>`: output file (default `baddomains.bin`). It is written atomically (temp file + rename) with mode `0644`.
-   `-lists <path>`: a `blocklists.json` with the lists to download (normally edited from the web UI). If the file exists it is used and `-url` is ignored; if it does not, `-url` or the built-in defaults are used. Format: `{"lists": [{"url": "https://…", "name": "optional", "disabled": false}]}`.
-   `-url <url>`: blocklist to download. Repeat for several lists. If given, it replaces the built-in default lists.
-   `-extra <path>`: also compile the domains in this file into the output (default: none).
-   `-allow <path>`: exempt the domains in this file, in the same format (default: none). An allowed domain wins over every list: `cdn.example.com` is unblocked even if a list has `*.example.com`, and `*.example.com` in the allowlist unblocks `example.com` and all its subdomains.

The `noads` plugin reads its named lists and `allow.domains` itself (see [Your own lists](#your-own-lists)), so the provided units do not pass `-extra` or `-allow`; baking the lists in would stop the plugin from pausing or turning them off. Use these flags only when the output is used without the plugin. For both, a missing file is skipped and a file that exists but cannot be read fails the build.
-   `-status <path>`: write a JSON summary of the run (`version`, `started`, `finished`, `ok`, `error`, `entries`, `allowed`, `nodes`, `config`, and per list in `lists`: `url`, `entries`, `status`, `error`) to this file, atomically. It is written whether the build succeeds or fails.
-   `-cache <dir>`: download cache directory (default `tmp/cache`). Unchanged lists are not downloaded again: the builder sends back the server's `ETag` and `Last-Modified` (servers that get both use the ETag), and on "not modified" reuses the cached copy.
-   `-version`: print the version and exit.

If a list fails to download or cannot be parsed (say, a web page served instead of the list), the builder keeps its cached copy from the last successful download and reports it as `stale`. If there is no valid cached copy, the builder exits with an error and leaves the existing output file untouched.

Lines are read like a hosts file: a domain or `*.domain`, `0.0.0.0`/`127.0.0.1` followed by one or more domains, or `||domain^`, which like `*.domain` covers the domain and its subdomains. Text after `#` is a comment, as are lines starting with `!`. Anything that is not a valid host name (only letters, digits, `-` and `_` in each label) is skipped.

### Weekly rebuild with systemd

`contrib/systemd/` contains a service and timer that rebuild `/var/lib/coredns/noads/baddomains.bin` weekly, running as the `coredns` user. Everything lives in `/var/lib/coredns/noads`, owned by `coredns`:

-   `baddomains.bin`: the compiled downloaded lists.
-   `lists/<id>.domains`, `allow.domains`: your own lists, read by CoreDNS (see [Your own lists](#your-own-lists)).
-   `sources.json`: the named lists, which sources are disabled or paused (and until when), their schedules and the clients they apply to. If it cannot be read or parsed, it is moved to `sources.json.bad` and never written over: fix it and rename it back, then reload.
-   `blocklists.json`: the lists to download, edited from the web UI (see `-lists`).
-   `last-build.json`: the result of the last build (see `-status`).
-   `rebuild.request`: touching this file starts a rebuild through `noads-builder.path`, so anything running as `coredns` can request one without root (`touch /var/lib/coredns/noads/rebuild.request`). A request made while a build is running does not start another one.

`make dist` packages the `coredns` binary, `noads-builder` binary, systemd units, a default `Corefile` and an install script into `dist/noads-<version>-<os>-<arch>.tar.gz`. On the target machine:

```bash
tar xzf noads-*.tar.gz && cd noads-*/
./install.sh --diff                     # optional: show what would change
sudo ./install.sh                       # installs coredns, builder, units and default Corefile
sudo systemctl enable --now noads-builder.timer
sudo systemctl enable --now noads-builder.path   # optional: rebuild on request
sudo systemctl start noads-builder.service   # optional: build once now
```

`install.sh` installs both binaries to `/usr/local/bin`, installs `coredns.service` and `noads-builder` units, sets up default `/etc/coredns/Corefile` and `/etc/coredns/hosts` if missing, starts the services, and creates an empty `rebuild.request` so the first rebuild request is not missed. It overwrites the units on every run, so put local changes (extra `-url` flags, different paths) in a drop-in with `systemctl edit noads-builder.service` instead of editing the unit (to override `ExecStart`, add an empty `ExecStart=` line before the new one). Combine it with `reload` in the `Corefile` (see below) so CoreDNS picks up the new file without a restart.

### Running with Podman or Docker

A multi-stage `Containerfile` (also symlinked as `Dockerfile`) packages CoreDNS with the `noads` plugin, the `noads-builder` tool, a default `Corefile` listening on `:8053`, and an entrypoint script that handles initial bootstrap, periodic updates, and UI rebuild requests.

Build the container:

```bash
make container
# or: podman build -t noads .
```

#### Running as a systemd service (recommended)

`install.sh` can install or switch your system to run `noads` inside a Podman container managed by systemd:

```bash
sudo ./install.sh --container
```

This sets up `/etc/systemd/system/noads-container.service`, stops any host CoreDNS service to avoid port 53 conflicts, and creates the configuration file at `/etc/coredns/noads.env`.

To switch back to bare-metal anytime:

```bash
sudo ./install.sh --bare-metal
```

To inspect your current system setup without changes:

```bash
./install.sh --status
# or view differences:
./install.sh --diff
```

#### Running standalone with Podman or Docker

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
  noads:latest
```

The hardening options (`--read-only` through `--cap-add`) are optional; the image also runs with the engine's defaults. The entrypoint starts as root only to give the volumes to the `noads` user (uid 10053), which existing volumes from older images need, and then runs CoreDNS and the builder as that user. CoreDNS keeps only the capability to bind port 53. The generated upstream configuration lives in `/run/noads`, so the root filesystem can be read-only. The cache volume is optional too; without it, every container start downloads the lists again.

Example `/etc/coredns/noads.env`:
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

The container's default Corefile configures:
- Encrypted upstream resolution via DNS-over-TLS (DoT) with sequential failover.
- Resilient stale-cache serving (`cache 3600 { serve_stale }`).
- Optional custom records via `/etc/coredns/hosts`, with local `NXDOMAIN` answers for unmatched private/link-local reverse DNS (RFC 6303) when forwarding to public resolvers.
- Prometheus metrics on `:9153`. `noads-container.service` publishes them on `127.0.0.1` only, since they have no authentication.
- A [query log](#query-log) kept for 14 days (`querylog 14d`), which the web interface can pause or turn off.

## Configuration

To compile CoreDNS with `noads`, simply run:

```sh
make coredns
```

This automatically fetches the CoreDNS version declared in `go.mod`, applies the slim [`contrib/docker/plugin.cfg`](contrib/docker/plugin.cfg), and builds `./coredns`.

Alternatively, to add `noads` to an existing CoreDNS source checkout:

1.  Add `noads:github.com/gonzalop/noads` to `plugin.cfg`, just before `cache:cache` (plugins run in the order of that file). After `cache`, blocked answers stay cached, so pauses and unblocks take a while to apply; after `forward`, `noads` never runs. If you use the example `Corefile`'s reverse-DNS `template`, also move `template:template` below `hosts:hosts` so static `hosts` entries still win.
2.  Run `go generate` to regenerate the plugin list.
3.  Run `make` to build the `coredns` binary.

In your `Corefile`, configure the plugin as follows:

```
. {
    noads [/path/to/blocklists] [log] {
        reload <duration>
        ui [address]
        ttl <duration|seconds>
        querylog [keep]
        safesearch
        rebind_protect [off]
        block_mode <zero|nxdomain|nodata>
        hosts_file </path/to/hosts>
    }
    # other plugins
}
```

-   `</path/to/blocklists>` is the directory containing your blocklist files. If not provided, it defaults to `/var/lib/coredns/noads`. If specified, it must be an absolute path.
-   `log` is an optional parameter that enables verbose logging for blocked domains.
-   `reload <duration>` is an optional parameter that specifies how often to check the blocklist files for changes. The duration should be a valid Go duration string (e.g., "30s", "5m", "1h"). The files are reloaded only if `baddomains.bin`, a named list (`lists/*.domains`), `allow.domains`, `custom.hosts` or a `.txt` file was added, removed or modified (by size and modification time), so short intervals are cheap. Defaults to `1m`; `reload 0` turns it off, so the files are only loaded at startup.
-   `ui [address]` starts a web interface, by default on `127.0.0.1:8053`. Accepts a TCP `host:port` address or a Unix domain socket (`unix:/path/to/noads.sock`). See below.
-   `ttl <duration|seconds>` is an optional parameter that specifies the TTL of blocked A and AAAA answers (e.g., `10`, `30s`, `1m`). Defaults to `10s`.
-   `querylog [keep]` logs every query to `<dir>/querylog` and keeps it for `keep`: a duration such as `36h`, or days such as `30d`, at least `1h` (default `14d`). Logging starts on; the web interface can pause it or turn it off. See [Query log](#query-log).
-   `safesearch` enables strict SafeSearch and YouTube Restricted Mode enforcement for major search engines and YouTube (default: off). Can also be toggled in the Web UI.
-   `rebind_protect [off]` controls DNS rebinding protection against RFC 1918 / RFC 4193 private IP addresses from untrusted upstreams. On by default; specify `rebind_protect off` (or toggle in the Web UI) to disable.
-   `block_mode <zero|nxdomain|nodata>` configures the response returned for blocked domains (default `zero`: `0.0.0.0` for A, `::` for AAAA). `nxdomain` returns standard `NXDOMAIN` (domain not found), while `nodata` returns `NOERROR` with an empty answer. Can also be changed in the Web UI.
-   `hosts_file </path/to/hosts>` is an optional absolute path to a `/etc/hosts`-format file used for client name resolution (and client-name filtering in the query log). Checked for changes on every `reload` tick without reloading blocklists. Precedence: manual `client_aliases` > `custom.hosts` > `hosts_file` > PTR reverse DNS.

### Query log

With `querylog`, every query `noads` sees is written as a JSON line to a gzip file in `<dir>/querylog`, a new file each hour, named by the UTC time of its first query (`2026-10-29T14-05-12Z.jsonl.gz`):

```json
{"time":"2026-10-29T14:05:12.345Z","client":"192.168.1.40","name":"metrics.shop.com","type":"A","rcode":"NOERROR","result":"cname","source":"lists","via":"shop.tracker.net","ms":0.1}
```

`result` is `forwarded`, `allowed` (passed on because `allow.domains` has it), `blocked`, `cname` (blocked through a CNAME, see `via`), or `signal` (the NXDOMAIN for the Firefox and iCloud Private Relay names). `source` is the source that blocked it and `ms` the time to answer. Read the files with `zcat` and `jq`; the file being written ends without a gzip trailer until its hour is over, which `zcat` reports at the end.

`querylog/sum` holds a summary per hour (queries and blocks per minute, response times, and the top 100 domains, blocked domains and clients, with the blocked queries of each client), which the web interface's Queries tab reads. Files older than `keep` are deleted.

The log is made for slow disks and small machines: answering a query only adds it to a queue, and a background writer compresses it and writes to disk every 5 seconds, without `fsync` (a crash loses the last few seconds). If the writer falls behind, queries are left out of the log rather than slowed down, and `coredns_noads_querylog_dropped_total` counts them. Since `noads` runs before `cache`, cached answers are logged too.

The log records which device asked for which name, so treat `<dir>/querylog` as private: `noads` creates it with mode `0750` and its files with `0640`, readable only by the CoreDNS user and its group. If you create the directory yourself, give it the same mode.

The Logging card on the Queries tab can pause logging (5 minutes to 4 hours) or turn it off until you turn it back on, for example while a guest uses the network. Queries meanwhile are neither written nor counted, so they leave a gap in the chart. The Query log section of the Config tab can list clients not to log (IP addresses or subnets, with optional `# notes`, as in a source's client list), whose queries are neither written nor counted nor shown in Recently blocked, and delete the whole history (every log file and summary, and the Recently blocked list; logging goes on). The pause, the switch and the clients not to log are saved in `sources.json`, so restarts and Corefile reloads keep them; a pause that ended while CoreDNS was down is ignored. They are forgotten if `querylog` is removed from the Corefile. Server blocks with the same directory share one log (with the `keep` of the last one read), and a Corefile reload keeps writing it without a gap.

### Your own lists

Besides the downloaded lists, CoreDNS reads your own lists from the blocklist directory. They take the same lines as a downloaded list: a domain, `*.example.com` for a domain and all its subdomains, hosts-file lines starting with `0.0.0.0` or `127.0.0.1` (several domains per line are fine), or `||example.com^` (the same as `*.example.com`). Lines starting with `#` or `!` are comments. Hosts-file lines with any other address are rejected by the web UI and ignored otherwise.

-   Named block lists, in `lists/<id>.domains`: domains to block. You can have several ("Blocked domains", "Social Media", "Games", …), created, renamed and deleted from the web interface; their names are kept in `sources.json`. The first one, "Blocked domains", is created automatically.
-   `allow.domains`: domains never to block. An allowed domain wins over the downloaded lists and every named list; `*.example.com` allows `example.com` and all its subdomains, and an exact entry such as `cdn.example.com` is honored even if a list blocks `*.example.com`.
-   `custom.hosts`: local custom DNS records and host overrides (`<ip> <domain> [aliases...]`, e.g. `192.168.1.10 nas.home printer.home`). Answered authoritatively before upstream resolution.
-   **Temporary Snooze**: Any domain can be temporarily unblocked for 15 minutes (with active countdown banner and auto-expiration) from the web UI or via 1-click snooze buttons.

Edits take effect at the next `reload` check, without a rebuild. Each source (the downloaded lists, every named list, `allow.domains`, `custom.hosts`) can be paused, disabled, scheduled or limited to some clients from the web interface; all of it is saved in `sources.json`, so it survives restarts and Corefile reloads. A pause that ended while CoreDNS was down is ignored. Server blocks with the same directory share all of this, so a change made from the web interface applies to every one of them.

### Web interface

With `ui` set, CoreDNS serves a small admin page at `http://<address>/`, with a Config tab (`#config`), a Queries tab (`#queries`) and, while queries are not being logged, a Recently blocked tab (`#recent`). From it you can:

-   see when the downloaded lists were built and loaded, and how the last build went (from `last-build.json`), in the Downloaded lists tab;
-   create, rename and delete named lists, and edit them, `allow.domains`, and `custom.hosts` (Local DNS); lines are checked with the builder's rules before saving, and a save is refused if someone else changed the file in the meantime;
-   filter long lists in-editor using the domain filter search bar, or use **Sort & Deduplicate** to normalize and clean up list entries;
-   configure **Protection** settings: toggle strict SafeSearch & YouTube Restricted Mode, toggle DNS Rebinding Protection, and select the Block response mode (`0.0.0.0` / `::`, `NXDOMAIN`, or `NODATA`);
-   **Backup & Restore**: export or import a `.tar.gz` archive containing all configuration settings, blocklists, custom hosts, and passwords with one click;
-   pause all blocking from the header, or each source on its own with its Pause menu: for 5 minutes to 4 hours, or until you resume it (this disables the source and survives restarts until resumed). Resume all brings back every paused source;
-   schedule a source: give it time windows (days of the week, from and to, possibly across midnight) when it is active; outside them it is "scheduled off". Times use the clock and time zone of the machine running CoreDNS, which the page shows. Pausing a source wins over its schedule;
-   limit a source to some clients: only these clients, or everyone except these. Each line is an IP address or a subnet (`192.168.1.40`, `192.168.1.0/24`, `fd00::/8`), optionally followed by `# note`. Clients are told apart by the address CoreDNS sees the query come from, so this does not work when queries reach CoreDNS through another forwarder (a router's DNS proxy, for example): point the clients at CoreDNS directly. A scoped allowlist only exempts its clients;
-   add, remove, or turn off the downloaded lists, saved in `blocklists.json`. A curated list of popular suggested blocklists (ads, security/threat feeds, content filters) can be browsed and added with one click. Custom URLs can also be checked and added; before a list is added, CoreDNS downloads it once (http/https only, up to 50 MB, 30 s timeout, not from the CoreDNS machine itself or link-local addresses such as 169.254.169.254) and shows how many domains it has and which lines it would skip, so a broken URL or an HTML page is caught early. Changes apply at the next build;
-   request a rebuild of the downloaded lists (by touching `rebuild.request`, so `noads-builder.path` must be running);
-   check whether a domain is blocked, optionally for a given client, by which source, and why a list that has it does not apply (paused, off, not for this client, or not reloaded yet). Quickly add or remove domains from allow/block lists or snooze for 15m directly from the check dialog;
-   with `querylog`, choose clients not to log, give clients friendly names and delete the history in the Config tab; pause the query log or turn it off, and see queries and blocks over the last hour, day, 7 days, and up to `keep` (capped at 30 days), median and p95 query response times, query type distributions (A, AAAA, HTTPS, etc.), feed effectiveness metrics (Top Block Sources), and top domains, blocked domains and clients (with the share of their queries that was blocked), in the Queries tab (`#queries`). Below them, search the query log by part of a domain, client and result, newest first; stream live updates with the **Live** switch, which adds new queries at the top every 5 seconds and keeps the rows already shown, or with **Blocked live**, which does the same for blocked queries only; or export filtered query logs to **CSV**. Repeats of the same domain from the same client with the same result, one after another and less than 5 minutes apart, fold into one row with a ×N count;
-   without `querylog`, or while logging is paused or off, watch the last 200 blocked queries in the Recently blocked tab, kept only in memory and updated every 5 seconds. With logging on, the tab is hidden: **Blocked live** in the Queries tab shows the same. Repeats of the same domain from the same client, one after another and less than 5 minutes apart, fold into one row with a ×N count and every record type seen. One-click Allow, Block, Snooze (15m), and Copy actions are provided on every row. Clear empties the list for everyone viewing it.

The UI reads and writes files in the blocklist directory, so it must be the one the builder uses (`/var/lib/coredns/noads` with the provided units), and `coredns` must be able to write to it. Combine it with `reload` so list edits and rebuilt lists are picked up.

#### Authentication

Password authentication is optional. If configured, visiting the web UI presents a login prompt and protects all API endpoints using an `HttpOnly`, `SameSite=Lax` session cookie.

Failed logins are logged with the client address. After 5 failures in a row from one client, that client's logins are refused for 1 second, doubling with each further failure up to 1 minute; a correct password resets the count. After 50 failures from all clients together, logins from addresses that have not logged in successfully in the last 30 days wait the same way, which stops guesses spread over many addresses without letting them lock you out. Failures are forgotten after 15 minutes without one. The client address is the connection's, or the last `X-Forwarded-For` entry when the connection comes from loopback or a local Unix socket (a reverse proxy on the same machine).

The password is read at startup from the first source that is present:
1. **Systemd credential**: `$CREDENTIALS_DIRECTORY/noads_password` (set via `LoadCredential=noads_password:/path/to/secret` or `SetCredential=noads_password:...` in your systemd service override).
2. **Secret file**: Path specified in the `NOADS_PASSWORD_FILE` environment variable.
3. **Container secret**: `/run/secrets/noads_password` (standard Docker/Podman secret mount).
4. **Environment variable**: `NOADS_PASSWORD` (e.g. in `/etc/coredns/noads.env` or `--env-file .env`).
5. **State directory password file**: `<dir>/password` (e.g. `/var/lib/coredns/noads/password`, mode `0600`). Both `install.sh` and the container generate a random 16-character legible password here if none exists.

If one of these files exists but cannot be read (for example, it is owned by root and CoreDNS runs as `coredns`), or `NOADS_PASSWORD_FILE` names a file that does not exist, the web UI does not start and CoreDNS logs an error; DNS keeps working. `install.sh` makes `<dir>/password` owned by `coredns`.

If none of these are present (or if the file is empty), authentication is disabled (convenient when running behind an authenticating reverse proxy or restricted to `127.0.0.1`). When using a reverse proxy (e.g. Nginx, Caddy, Apache) for HTTPS/TLS termination, it can either proxy directly to the Web UI (relying on the built-in login prompt) or authenticate via credentials.

To disable password authentication permanently, truncate the password file to 0 bytes and restart CoreDNS:

```bash
sudo truncate -s 0 /var/lib/coredns/noads/password
sudo systemctl restart coredns  # or: sudo systemctl restart noads-container
```

*(Note: Truncating rather than deleting the file ensures that `install.sh` and the container startup script will not re-generate a new random password).*

Over TCP, requests must name the server by IP address, `localhost` or the machine's hostname, which stops DNS rebinding attacks (Unix domain sockets skip this check so a reverse proxy can forward its own `Host` header), and changes sent from other websites are refused.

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

-   `coredns_noads_blocked_count_total{source}`: The total number of blocked requests. `source` is `lists` for the downloaded lists, or the id of one of your named lists.
-   `coredns_noads_refused_count_total{qclass,qtype}`: The total number of blocked names queried with a type other than A/AAAA (for example HTTPS, MX or TXT). They get an empty answer (NOERROR with no records); versions up to 0.10.0 refused them, hence the name.
-   `coredns_noads_last_update_time_seconds`: Unix time of the last successful blocklist load.
-   `coredns_noads_querylog_dropped_total`: Queries left out of the query log because its writer fell behind.

From the builder's `last-build.json`, read on each scrape (missing if the builder has not run with `-status`):

-   `coredns_noads_build_finished_time_seconds`: Unix time the last build finished.
-   `coredns_noads_build_success`: 1 if the last build succeeded, else 0.
-   `coredns_noads_list_entries{url,name}`: Domains taken from each downloaded list.
-   `coredns_noads_list_up{url,name}`: 1 if the list was downloaded or its cache was current, 0 if the download failed.
-   `coredns_noads_list_changed_time_seconds{url,name}`: Unix time the list's content last changed.

For example, alert on a list that has not changed in two weeks with `time() - coredns_noads_list_changed_time_seconds > 14 * 86400`.

Queries let through while blocking is paused are not counted.

## Usage

The usual setup is the builder writing `baddomains.bin` (see above). Without it, `noads` loads text files instead: create a directory and populate it with text files containing the domains you want to block, one domain per line. For example:

`/var/lib/coredns/noads/ads.txt`:
```
ad.doubleclick.net
ads.google.com
...
```

They take the same lines as the named lists (hosts-file lines and comments included). Text files are a fallback for the downloaded lists: they are only read when `baddomains.bin` is missing or unreadable. The named lists and `allow.domains` apply either way.

## Building and Testing

Common tasks are managed via `Makefile`:

```bash
# Run tests with race detection and atomic coverage
make test

# Check code formatting
make fmt

# Test the web UI in headless Chrome or Chromium (skipped if neither is
# installed; set NOADS_CHROME=/path/to/chrome if it is not on PATH)
make test-browser

# Build builder tool
make builder

# Run benchmarks
make benchmark

# Build multi-arch Linux release tarballs and SHA256SUMS.txt into release/
make -f Makefile.release release
```

### Releases

Pushing a version tag (`git tag v0.20.0 && git push origin v0.20.0`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml), which:

1. Runs `make -f Makefile.release release` to build static `linux/amd64`, `linux/arm64`, and `linux/arm` (`GOARM=7`) tarballs plus `SHA256SUMS.txt`, and publishes them to a GitHub Release.
2. Builds and pushes a multi-arch (`linux/amd64`, `linux/arm64`) container image to `ghcr.io/gonzalop/noads`.

To build the same release artifacts locally without CI, run `make -f Makefile.release release` (override architectures with `LINUX_ARCH="amd64 arm64"`).

## Data Structure

`noads` uses a highly optimized **Packed Trie** designed for minimum memory footprint and cache-friendly lookups.

### Memory Layout
The entire trie is stored in two flat arrays:
1.  **Nodes**: A slice of 8-byte fixed-size structs, laid out level by level (breadth first).
2.  **Labels**: A single byte slice containing all domain labels (e.g., "com", "google", "ads").

### Node Structure (8 bytes)
Each node is bit-packed into two 32-bit words:
-   **ChildInfo**:
    -   `FirstChildIdx` (30 bits): Index in the Nodes array where this node's children start.
    -   `Flags` (2 bits): Status flags (`FlagBlocked` and `FlagBlockSubdomains`).
-   **LabelInfo**:
    -   `LabelOffset` (26 bits): Starting position of the label in the Labels array (up to 64 MB of labels).
    -   `LabelLen` (6 bits): Length of the label string (max 63 chars, per DNS spec).

No child count is stored: because nodes are laid out level by level, a node's children end where the next node's children start.

### Allowlist exceptions
This applies to files built with the builder's `-allow` flag; the plugin keeps `allow.domains` in a separate trie instead. A node that blocks its subdomains normally has no children. When the allowlist exempts names below it, the builder keeps only the nodes leading to those exceptions, and the flags of nodes below a blocking ancestor change meaning: `01` means "allowed, subdomains still blocked", `11` means "allowed with all subdomains", and `00` is just a path. Outside a blocked subtree, `10` means "subdomains blocked, the name itself allowed". The file version did not change: older plugins read new files and simply ignore the allowlist.

### Optimizations
-   **Contiguous Children**: All children of a parent node are stored consecutively in the Nodes array. This allows the parent to point to them using a single `FirstChildIdx` (the end comes from the next node), eliminating the need for a separate indirection table or pointers. The level-by-level order also keeps the most visited top levels close together.
-   **Binary Search**: Since children are sorted alphabetically during the build phase, lookups within a node's children use an allocation-free binary search.
-   **Label Deduplication**: Identical labels across different branches (e.g., "ads", "analytics", "cdn") share offsets in the global `Labels` byte slice, reducing string storage by ~15% and improving lookup cache locality without wire-format changes.
-   **Pointer-Free**: The structure uses array indices instead of pointers, making it trivial to serialize/deserialize and significantly reducing pressure on the Go Garbage Collector.
-   **Right-to-Left Search**: DNS queries are parsed from right to left (TLD first) to match the Trie's hierarchical structure, allowing for early exit on non-blocked TLDs.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
