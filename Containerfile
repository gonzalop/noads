# Multi-stage build for noads + CoreDNS
#
# Build:
#   podman build -t noads .
#   # or: docker build -t noads .
#
# Run with optional password authentication & upstream DNS:
#   # 1. Env file (recommended for Docker/Podman):
#   echo "NOADS_PASSWORD=secret" > noads.env
#   echo "UPSTREAM_DNS=cloudflare" >> noads.env  # cloudflare, quad9, google, or custom
#   # For custom DoT with IP endpoints:
#   # echo "UPSTREAM_DNS=tls://9.9.9.9 tls://149.112.112.112" >> noads.env
#   # echo "UPSTREAM_TLS_SERVERNAME=dns.quad9.net" >> noads.env
#   podman run -d --name noads -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
#     -v noads-data:/var/lib/coredns/noads --env-file noads.env noads:latest
#
#   # 2. Container secret mount:
#   podman run -d --name noads -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
#     -v noads-data:/var/lib/coredns/noads -v /path/to/password:/run/secrets/noads_password:ro noads:latest
#
#   # 3. Direct environment variable:
#   podman run -d --name noads -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
#     -v noads-data:/var/lib/coredns/noads -e NOADS_PASSWORD=secret noads:latest

FROM golang:alpine AS builder

RUN apk add --no-cache git make

# CoreDNS version matching go.mod
ARG COREDNS_VERSION=v1.15.0

# Clone CoreDNS
WORKDIR /build
RUN git clone --depth 1 --branch ${COREDNS_VERSION} https://github.com/coredns/coredns.git /build/coredns

# Copy local noads source
WORKDIR /src/noads
COPY . .

# Build noads-builder
RUN cd /src/noads/cmd/builder && CGO_ENABLED=0 go build -ldflags="-s -w" -o /build/noads-builder

# Configure CoreDNS with noads
WORKDIR /build/coredns
RUN go mod edit -replace github.com/gonzalop/noads=/src/noads && \
    sed -i '/^cache:cache/i noads:github.com/gonzalop/noads' plugin.cfg && \
    go generate coredns.go && \
    go get github.com/gonzalop/noads && \
    CGO_ENABLED=0 go build -v -ldflags="-s -w" -o /build/coredns

# Runtime stage
FROM alpine:latest

RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /build/coredns /usr/local/bin/coredns
COPY --from=builder /build/noads-builder /usr/local/bin/noads-builder
COPY contrib/docker/Corefile /etc/coredns/Corefile
COPY contrib/docker/upstream_primary.conf /etc/coredns/upstream_primary.conf
COPY contrib/docker/upstream_secondary.conf /etc/coredns/upstream_secondary.conf
COPY contrib/docker/hosts /etc/coredns/hosts
COPY contrib/docker/entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh /usr/local/bin/coredns /usr/local/bin/noads-builder && \
    mkdir -p /var/lib/coredns/noads /var/cache/noads

VOLUME ["/var/lib/coredns/noads"]

EXPOSE 53/udp 53/tcp 8053/tcp 9153/tcp

ENTRYPOINT ["/entrypoint.sh"]
