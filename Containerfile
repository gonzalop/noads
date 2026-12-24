# Multi-stage build for noads + CoreDNS
#
# Build:
#   make container
#   # or: podman build -t noads .
#   # or: docker build -t noads .
#
# Run with optional password authentication & upstream DNS:
#   # 1. Config file (recommended): /etc/coredns/noads.env
#   podman run -d --name noads -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
#     -v noads-data:/var/lib/coredns/noads --env-file /etc/coredns/noads.env noads:latest
#
#   # 2. Systemd + Podman service:
#   sudo ./contrib/install.sh --container
#
#   # 3. Direct environment variables:
#   podman run -d --name noads -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
#     -v noads-data:/var/lib/coredns/noads -e NOADS_PASSWORD=secret noads:latest

# Base images are pinned; bump them together with COREDNS_VERSION.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24 AS builder

RUN apk add --no-cache git make

# CoreDNS version matching go.mod
ARG COREDNS_VERSION=v1.15.0

# Clone CoreDNS
WORKDIR /build
RUN git clone --depth 1 --branch ${COREDNS_VERSION} https://github.com/coredns/coredns.git /build/coredns

# Copy local noads source
WORKDIR /src/noads
COPY . .

ARG TARGETOS
ARG TARGETARCH
ARG VERSION

# Build noads-builder
RUN cd /src/noads/cmd/builder && \
    VER="${VERSION:-$(cat /src/noads/.version 2>/dev/null || echo dev)}" && \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
      go build -ldflags="-s -w -X main.version=${VER}" -o /build/noads-builder

# Configure CoreDNS with noads
WORKDIR /build/coredns
RUN go mod edit -replace github.com/gonzalop/noads=/src/noads && \
    cp /src/noads/contrib/docker/plugin.cfg plugin.cfg && \
    go generate coredns.go && \
    go get github.com/gonzalop/noads && \
    VER="${VERSION:-$(cat /src/noads/.version 2>/dev/null || echo dev)}" && \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
      go build -v -ldflags="-s -w -X github.com/gonzalop/noads.Version=${VER}" -o /build/coredns-bin

# Runtime stage
FROM alpine:3.24.3

# setpriv lets the entrypoint drop from root to the noads user, keeping only
# the capability to bind port 53.
RUN apk add --no-cache ca-certificates tzdata setpriv && \
    addgroup -S -g 10053 noads && \
    adduser -S -D -H -u 10053 -G noads -h /var/lib/coredns/noads -s /sbin/nologin noads

COPY --from=builder /build/coredns-bin /usr/local/bin/coredns
COPY --from=builder /build/noads-builder /usr/local/bin/noads-builder
COPY contrib/docker/Corefile /etc/coredns/Corefile
COPY contrib/docker/hosts /etc/coredns/hosts
COPY contrib/docker/entrypoint.sh /entrypoint.sh
COPY LICENSE LICENSE-COREDNS /usr/share/licenses/noads/

RUN chmod +x /entrypoint.sh /usr/local/bin/coredns /usr/local/bin/noads-builder && \
    mkdir -p /var/lib/coredns/noads /var/cache/noads /run/noads && \
    chown noads:noads /var/lib/coredns/noads /var/cache/noads && \
    chmod 1777 /run/noads

VOLUME ["/var/lib/coredns/noads", "/var/cache/noads"]

EXPOSE 53/udp 53/tcp 8053/tcp 9153/tcp

# The entrypoint starts as root to fix volume ownership and write the
# upstream configuration, then runs CoreDNS and the builder as noads.
ENTRYPOINT ["/entrypoint.sh"]
