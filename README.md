# noads - A CoreDNS ad-blocking plugin

`noads` is a CoreDNS plugin that blocks DNS queries for ad-serving domains by resolving them to a non-routable address. This effectively prevents ad content from being loaded, speeding up browsing and improving privacy.

## What it does

The plugin responds to A and AAAA queries for blocked domains with `0.0.0.0` and `::` respectively. For other query types, it returns `RcodeRefused`.

## How it works

At startup, `noads` loads a list of domains to block from all `.txt` files in a specified directory. Each line in the file is treated as a domain to be blocked. The plugin then efficiently checks incoming DNS queries against this blocklist.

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
    }
    # other plugins
}
```

-   `</path/to/blocklists>` is the directory containing your blocklist text files. If not provided, it defaults to `/var/lib/coredns/noads`.
-   `log` is an optional parameter that enables verbose logging for blocked domains.
-   `reload <duration>` is an optional parameter that specifies how often to reload the blocklist files from disk. The duration should be a valid Go duration string (e.g., "30s", "5m", "1h"). If not specified, the blocklist is only loaded at startup.

## Metrics

`noads` exposes the following Prometheus metrics:

-   `coredns_noads_blocked_requests_total`: The total number of blocked requests.
-   `coredns_noads_refused_requests_total`: The total number of refused requests (for non-A/AAAA queries).
-   `coredns_noads_reload_timestamp_seconds`: The timestamp of the last blocklist reload.

## Usage

Create a directory and populate it with text files containing the domains you want to block, one domain per line. For example:

`/var/lib/coredns/noads/ads.txt`:
```
ad.doubleclick.net
ads.google.com
...
```

## Building

To build the `noads` plugin, you need to have a Go environment set up.

```
go build
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.