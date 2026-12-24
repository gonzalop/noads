# Development & Releases

## Building and Testing

Common tasks are managed via [`Makefile`](../Makefile):

```bash
# Run unit tests with race detection
make test

# Run linters (go vet, revive, staticcheck)
make lint

# Check code formatting
make fmt

# Test the web UI in headless Chrome or Chromium (skipped if neither is
# installed; set NOADS_CHROME=/path/to/chrome if it is not on PATH)
make test-browser

# Build the blocklist builder tool
make builder

# Build CoreDNS with the noads plugin
make coredns

# Run trie benchmarks
make benchmark

# Build multi-arch Linux release tarballs and SHA256SUMS.txt into release/
make -f Makefile.release release
```

Run `make help` to see all available targets (`make full`, `make vuln`, `make coverage`, etc.).

## Releases

Pushing a version tag (`git tag v0.20.0 && git push origin v0.20.0`) triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml), which:

1. Runs `make -f Makefile.release release` to build static `linux/amd64`, `linux/arm64`, and `linux/arm` (`GOARM=7`) tarballs plus `SHA256SUMS.txt`, and publishes them to a GitHub Release.
2. Builds and pushes a multi-arch (`linux/amd64`, `linux/arm64`) container image to `ghcr.io/gonzalop/noads`.

The workflow can also be dry-run manually via **Actions → Release → Run workflow** (`workflow_dispatch`); it builds both jobs without publishing unless triggered by a `v*` tag.

To build the same release artifacts locally without CI, run `make -f Makefile.release release` (override target architectures with `LINUX_ARCH="amd64 arm64"`).
