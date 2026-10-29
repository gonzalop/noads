# noads State Directory

This directory contains the runtime state, blocklists, and operational files for the noads CoreDNS ad-blocking plugin.

## Files and Directories

- **baddomains.bin**
  Compiled binary trie of blocked domains produced by `noads-builder` from remote feeds. Provides zero-allocation, high-performance domain matching.

- **lists/**
  Directory holding custom block lists (`<id>.domains`), formatted with one domain or hosts entry per line.
  - **lists/blocked.domains**: Default custom block list ("Blocked domains").
  - **lists/<id>.domains**: Additional custom block lists created via the Web UI or placed manually.

- **allow.domains**
  Allowlist of domains and subdomains exempt from blocking, one domain per line.

- **sources.json**
  Configuration state for sources: tracks enabled/disabled status, temporary pause durations, time-based schedules, client scopes (IPs/subnets), query log exclusions, and friendly client aliases.

- **rebuild.request**
  Trigger file watched by systemd (`noads-builder.path`) or the container entrypoint. Modifying or touching this file (`touch rebuild.request`) triggers an immediate download and rebuild by `noads-builder`.

- **password**
  Web UI authentication password file (permissions 0600). When present, Web UI sessions require this password.

- **blocklists.json**
  Upstream blocklist feed URLs and settings managed via the Web UI Settings tab, read by `noads-builder`.

- **builder.status**
  JSON status report written by `noads-builder` after each build, detailing download success, rule counts, and compile timestamps.

- **querylog/**
  Directory containing DNS query logs (when `querylog` is configured in Corefile):
  - **YYYY-MM-DD-HH.json.gz**: Hourly compressed query logs.
  - **sum**: Compact hourly query statistics aggregated for the Web UI Queries tab.

- **extra.domains**
  Legacy custom block list. Automatically migrated into `lists/blocked.domains` on first startup; retained for backward compatibility.

- **README.md**
  This reference file describing the directory layout and purpose of each file.
