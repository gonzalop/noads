# Configuration, Web UI & Metrics

## Building CoreDNS with `noads`

To compile CoreDNS with `noads`, run:

```sh
make coredns
```

This automatically fetches the CoreDNS version declared in `go.mod`, applies the slim [`contrib/docker/plugin.cfg`](../contrib/docker/plugin.cfg), and builds `./coredns`.

Alternatively, to add `noads` to an existing CoreDNS source checkout:

1. Add `noads:github.com/gonzalop/noads` to `plugin.cfg`, just before `cache:cache` (plugins run in the order of that file). After `cache`, blocked answers stay cached, so pauses and unblocks take a while to apply; after `forward`, `noads` never runs. If you use the example `Corefile`'s reverse-DNS `template`, also move `template:template` below `hosts:hosts` so static `hosts` entries still win.
2. Run `go generate` to regenerate the plugin list.
3. Run `make` to build the `coredns` binary.

## Corefile Directives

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

- `</path/to/blocklists>`: directory containing your blocklist files. Defaults to `/var/lib/coredns/noads`. If specified, must be an absolute path.
- `log`: enables verbose logging for blocked domains.
- `reload <duration>`: how often to check blocklist files for changes (any valid Go duration such as `30s`, `5m`, `1h`). Files are reloaded only if `baddomains.bin`, a named list (`lists/*.domains`), `allow.domains`, `custom.hosts`, or a `.txt` file was added, removed, or modified (by size and modification time), so short intervals are cheap. Defaults to `1m`; `reload 0` disables periodic reloads.
- `ui [address]`: starts the web interface, by default on `127.0.0.1:8053`. Accepts a TCP `host:port` address or a Unix domain socket (`unix:/path/to/noads.sock`).
- `ttl <duration|seconds>`: TTL of blocked A and AAAA answers (e.g., `10`, `30s`, `1m`). Defaults to `10s`.
- `querylog [keep]`: logs every query to `<dir>/querylog` and keeps it for `keep` (a duration such as `36h`, or days such as `30d`, at least `1h`; default `14d`). Logging starts on; the web interface can pause it or turn it off.
- `safesearch`: enables strict SafeSearch and YouTube Restricted Mode enforcement for Google, Bing, DuckDuckGo, YouTube, and Yandex (default: off). Can also be toggled in the Web UI.
- `rebind_protect [off]`: controls DNS rebinding protection against RFC 1918 / RFC 4193 private IP addresses from untrusted upstreams. On by default; specify `rebind_protect off` (or toggle in the Web UI) to disable. Authoritative local records (`hosts`, `file`), local TLDs (`.lan`, `.local`, `.home.arpa`), and allowed domains are exempt.
- `block_mode <zero|nxdomain|nodata>`: response returned for blocked domains (default `zero`: `0.0.0.0` for A, `::` for AAAA). `nxdomain` returns `NXDOMAIN`; `nodata` returns `NOERROR` with an empty answer. Can also be changed in the Web UI.
- `hosts_file </path/to/hosts>`: optional absolute path to a `/etc/hosts`-format file used for client name resolution (and client-name filtering in the query log). Checked on every `reload` tick without reloading blocklists. Precedence: manual `client_aliases` > `custom.hosts` > `hosts_file` > PTR reverse DNS.

Minimal example:

```
. {
    noads {
        reload 1m
        ui
    }
    forward . 1.1.1.1
}
```

## Your Own Lists

Besides the downloaded lists, CoreDNS reads your own lists from the blocklist directory. They take the same lines as a downloaded list: a domain, `*.example.com` for a domain and all its subdomains, hosts-file lines starting with `0.0.0.0` or `127.0.0.1` (several domains per line are fine), or `||example.com^` (same as `*.example.com`). Lines starting with `#` or `!` are comments. Hosts-file lines with any other address are rejected by the web UI and ignored otherwise.

- **Named block lists** (`lists/<id>.domains`): domains to block. You can create, rename, and delete multiple lists ("Blocked domains", "Social Media", "Games", …) from the web interface; their names are kept in `sources.json`. The first one, "Blocked domains", is created automatically.
- **`allow.domains`**: domains never to block. An allowed domain wins over the downloaded lists and every named list; `*.example.com` allows `example.com` and all its subdomains, and an exact entry such as `cdn.example.com` is honored even if a list blocks `*.example.com`.
- **`custom.hosts`**: local custom DNS records and host overrides (`<ip> <domain> [aliases...]`, e.g. `192.168.1.10 nas.home printer.home`). Answered authoritatively before upstream resolution.
- **Temporary Snooze**: any domain can be temporarily unblocked for 15 minutes (with an active countdown banner and auto-expiration) from the web UI or via 1-click snooze buttons.

Edits take effect at the next `reload` check without a rebuild. Each source (the downloaded lists, every named list, `allow.domains`, `custom.hosts`) can be paused, disabled, scheduled, or limited to specific clients from the web interface; all state is saved in `sources.json` and survives restarts and Corefile reloads. A pause that ended while CoreDNS was down is ignored. Server blocks with the same directory share all of this.

## Web Interface

With `ui` set, CoreDNS serves an admin page at `http://<address>/`, with a Config tab (`#config`), a Queries tab (`#queries`), and—while queries are not being logged—a Recently blocked tab (`#recent`). From it you can:

- see when the downloaded lists were built and loaded, and how the last build went (from `last-build.json`);
- create, rename, and delete named lists, and edit them, `allow.domains`, and `custom.hosts` (Local DNS); lines are validated with the builder's rules before saving, and saves are refused if someone else changed the file in the meantime;
- filter long lists in-editor, or use **Sort & Deduplicate** to normalize and clean up entries;
- configure **Protection** settings: SafeSearch & YouTube Restricted Mode, DNS Rebinding Protection, and Block response mode (`zero`, `nxdomain`, `nodata`);
- **Backup & Restore**: export or import a `.tar.gz` archive containing configuration, blocklists, custom hosts, and passwords;
- pause all blocking from the header, or pause/disable individual sources (5 minutes to 4 hours, or until resumed);
- schedule a source with weekday and time windows (including across midnight, using the CoreDNS machine's local time); pausing wins over schedules;
- scope any source to specific clients (only these clients, or everyone except these) by IP address or subnet (`192.168.1.40`, `192.168.1.0/24`, `fd00::/8`, with optional `# note`). Point clients at CoreDNS directly so CoreDNS sees their real IP;
- browse curated suggested blocklists or check and add custom URLs into `blocklists.json` (fetched once with SSRF/size/timeout guards to preview domain counts and skipped lines), and request a rebuild (touches `rebuild.request`);
- check whether a domain is blocked (optionally for a specific client), why a list does not apply, and allow/block/snooze directly from the dialog;
- inspect query stats, response time percentiles (median/p95), query types, feed effectiveness, search logs, stream live updates (**Live** / **Blocked live**), and export filtered logs to CSV.

The UI reads and writes files in the blocklist directory, so it must be the one the builder uses (`/var/lib/coredns/noads` with the provided units), and `coredns` must be able to write to it. Combine it with `reload` so list edits and rebuilt lists are picked up.

![Sources and downloaded blocklists](images/config-1.png)

![Per-source scheduling](images/scheduler.png)

![Protection and query log settings](images/protection-query-log.png)

### Authentication

Password authentication is optional. If configured, visiting the web UI presents a login prompt and protects all API endpoints using an `HttpOnly`, `SameSite=Lax` session cookie.

Failed logins are logged with the client address. After 5 failures in a row from one client, that client's logins are refused for 1 second, doubling with each further failure up to 1 minute; a correct password resets the count. After 50 failures from all clients together, logins from addresses that have not logged in successfully in the last 30 days wait the same way, stopping distributed guesses without locking out known clients. Failures decay after 15 quiet minutes. The client address is the connection's, or the last `X-Forwarded-For` entry when the connection comes from loopback or a local Unix socket.

The password is read at startup from the first source that is present:
1. **Systemd credential**: `$CREDENTIALS_DIRECTORY/noads_password` (via `LoadCredential=` or `SetCredential=`).
2. **Secret file**: path in `NOADS_PASSWORD_FILE`.
3. **Container secret**: `/run/secrets/noads_password`.
4. **Environment variable**: `NOADS_PASSWORD`.
5. **State directory password file**: `<dir>/password` (mode `0600`). Both `install.sh` and the container generate a random 16-character password here if none exists.

If one of these files exists but cannot be read, or `NOADS_PASSWORD_FILE` names a missing file, the web UI does not start and CoreDNS logs an error (DNS keeps working).

If none are present (or the file is empty), authentication is disabled. To disable authentication permanently without `install.sh` or the container regenerating a password, truncate the password file to 0 bytes and restart:

```bash
sudo truncate -s 0 /var/lib/coredns/noads/password
sudo systemctl restart coredns  # or: sudo systemctl restart noads-container
```

Over TCP, requests must name the server by IP address, `localhost`, or the machine's hostname (preventing DNS rebinding attacks; Unix domain sockets skip this check for reverse proxies), and cross-site state changes are refused.

### HTTPS with a Reverse Proxy (Caddy)

To serve the Web UI over HTTPS, put it behind a reverse proxy such as [Caddy](https://caddyserver.com/) over either a Unix domain socket or loopback TCP.

**Unix socket (recommended on the same host):** configure `ui unix:/run/coredns/noads.sock` in your `Corefile` (add the proxy user, e.g. `caddy`, to the `coredns` group so it can connect to the `0660` socket):

```caddyfile
dns.example.com {
    reverse_proxy unix//run/coredns/noads.sock
}
```

**Loopback TCP:** with the default `ui 127.0.0.1:8053`, set the upstream `Host` header to `localhost` so `noads`'s TCP DNS-rebinding check accepts requests for your custom domain:

```caddyfile
dns.example.com {
    reverse_proxy 127.0.0.1:8053 {
        header_up Host localhost
    }
}
```

In both cases, `noads` trusts `X-Forwarded-For` from loopback and Unix sockets for login rate limiting.

## Query Log

With `querylog`, every query `noads` sees is written as a JSON line to a gzip file in `<dir>/querylog`, a new file each hour, named by the UTC time of its first query (`2026-10-29T14-05-12Z.jsonl.gz`):

```json
{"time":"2026-10-29T14:05:12.345Z","client":"192.168.1.40","name":"metrics.shop.com","type":"A","rcode":"NOERROR","result":"cname","source":"lists","via":"shop.tracker.net","ms":0.1}
```

`result` is `forwarded`, `allowed`, `blocked`, `cname` (blocked through a CNAME; see `via`), or `signal` (the NXDOMAIN for Firefox DoH / iCloud Private Relay canary names). `source` is the source that blocked it and `ms` the answer time. Files can be read with `zcat` and `jq` (the active hour's file has no gzip trailer until the hour ends).

`querylog/sum` holds hourly summaries read by the Queries tab, and files older than `keep` are deleted automatically.

The log is designed for slow disks and small machines: answering a query only enqueues an entry, and a background writer compresses and flushes every 5 seconds without `fsync`. If the writer falls behind, entries are dropped rather than slowing DNS, and `coredns_noads_querylog_dropped_total` counts them. Since `noads` runs before `cache`, cached answers are logged too.

Treat `<dir>/querylog` as private: `noads` creates it with mode `0750` and files with `0640`.

From the web UI you can pause or disable logging, exclude specific clients/subnets, assign client aliases, or delete the entire history. These settings are saved in `sources.json` and survive restarts and Corefile reloads.

![Live query log](images/querylog-logging.png)

## Metrics

`noads` exposes the following Prometheus metrics:

- `coredns_noads_blocked_count_total{source}`: total blocked requests (`lists` for downloaded lists, or a named list's id).
- `coredns_noads_refused_count_total{qclass,qtype}`: blocked names queried with a type other than A/AAAA (e.g. HTTPS, MX, TXT), which receive an empty NOERROR answer (versions up to 0.10.0 returned REFUSED, hence the metric name).
- `coredns_noads_last_update_time_seconds`: Unix time of the last successful blocklist load.
- `coredns_noads_querylog_dropped_total`: queries dropped from the query log because the writer fell behind.

From the builder's `last-build.json`, read on each scrape (omitted if the builder has not run with `-status`):

- `coredns_noads_build_finished_time_seconds`: Unix time the last build finished.
- `coredns_noads_build_success`: `1` if the last build succeeded, else `0`.
- `coredns_noads_list_entries{url,name}`: domains taken from each downloaded list.
- `coredns_noads_list_up{url,name}`: `1` if the list was downloaded or its cache was current, `0` if the download failed.
- `coredns_noads_list_changed_time_seconds{url,name}`: Unix time the list's content last changed.

For example, alert on a stale list with `time() - coredns_noads_list_changed_time_seconds > 14 * 86400`. Queries let through while blocking is paused are not counted.
