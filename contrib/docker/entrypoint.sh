#!/bin/sh
set -e

NOADS_DIR="${NOADS_DIR:-/var/lib/coredns/noads}"
NOADS_CACHE="${NOADS_CACHE:-/var/cache/noads}"
NOADS_CONFIG="${NOADS_CONFIG:-/etc/coredns/Corefile}"
# Periodic rebuild interval in seconds. Defaults to 7 days (604800s). Set to 0 to disable.
REBUILD_INTERVAL="${REBUILD_INTERVAL:-604800}"

mkdir -p "$NOADS_DIR" "$NOADS_CACHE"

# Configure secure upstream DNS if the config directory is writeable
configure_upstreams() {
    upstream="${UPSTREAM_DNS:-cloudflare}"
    config_dir="$(dirname "$NOADS_CONFIG")"
    if [ ! -w "$config_dir" ]; then
        return 0
    fi

    if [ ! -f "$config_dir/hosts" ]; then
        touch "$config_dir/hosts"
    fi

    case "$upstream" in
        cloudflare)
            echo "[noads] Upstream DNS: Cloudflare Security DoT (primary) + Quad9 DoT (secondary)"
            cat << 'EOF' > "$config_dir/upstream_primary.conf"
forward . tls://1.1.1.2 tls://1.0.0.2 {
    tls
    tls_servername cloudflare-dns.com
    max_fails 1
    expire 1h
    health_check 5s
    policy round_robin
}
EOF
            cat << 'EOF' > "$config_dir/upstream_secondary.conf"
forward . tls://9.9.9.9 tls://149.112.112.112 {
    tls
    tls_servername dns.quad9.net
    max_fails 1
    expire 1h
    health_check 5s
    policy round_robin
}
EOF
            ;;
        quad9)
            echo "[noads] Upstream DNS: Quad9 DoT (primary) + Cloudflare Security DoT (secondary)"
            cat << 'EOF' > "$config_dir/upstream_primary.conf"
forward . tls://9.9.9.9 tls://149.112.112.112 {
    tls
    tls_servername dns.quad9.net
    max_fails 1
    expire 1h
    health_check 5s
    policy round_robin
}
EOF
            cat << 'EOF' > "$config_dir/upstream_secondary.conf"
forward . tls://1.1.1.2 tls://1.0.0.2 {
    tls
    tls_servername cloudflare-dns.com
    max_fails 1
    expire 1h
    health_check 5s
    policy round_robin
}
EOF
            ;;
        google)
            echo "[noads] Upstream DNS: Google DoT (primary) + Cloudflare DoT (secondary)"
            cat << 'EOF' > "$config_dir/upstream_primary.conf"
forward . tls://8.8.8.8 tls://8.8.4.4 {
    tls
    tls_servername dns.google
    max_fails 1
    expire 1h
    health_check 5s
    policy round_robin
}
EOF
            cat << 'EOF' > "$config_dir/upstream_secondary.conf"
forward . tls://1.1.1.1 tls://1.0.0.1 {
    tls
    tls_servername cloudflare-dns.com
    max_fails 1
    expire 1h
    health_check 5s
    policy round_robin
}
EOF
            ;;
        *)
            echo "[noads] Upstream DNS: custom forwarder ($upstream)"
            cat << EOF > "$config_dir/upstream_primary.conf"
forward . $upstream {
    max_fails 1
    expire 1h
    health_check 5s
    policy round_robin
}
EOF
            cat << EOF > "$config_dir/upstream_secondary.conf"
forward . $upstream {
    max_fails 1
    expire 1h
    health_check 5s
    policy round_robin
}
EOF
            ;;
    esac
}

configure_upstreams

run_builder() {
    echo "[noads] Running blocklist builder..."
    /usr/local/bin/noads-builder \
        -o "$NOADS_DIR/baddomains.bin" \
        -cache "$NOADS_CACHE" \
        -status "$NOADS_DIR/last-build.json" \
        -lists "$NOADS_DIR/blocklists.json" || true
}

# Initial build if baddomains.bin does not exist
if [ ! -f "$NOADS_DIR/baddomains.bin" ]; then
    echo "[noads] baddomains.bin not found. Performing initial build..."
    run_builder
fi

# Ensure rebuild.request exists so UI status checks don't fail
if [ ! -e "$NOADS_DIR/rebuild.request" ]; then
    touch "$NOADS_DIR/rebuild.request"
fi

marker="$NOADS_CACHE/.last_build_marker"
touch "$marker"

# Background watcher for UI rebuild requests and periodic updates
(
    last_periodic=$(date +%s)
    while true; do
        sleep 5
        now=$(date +%s)
        rebuild_needed=0

        if [ -s "$NOADS_DIR/rebuild.request" ] && [ "$NOADS_DIR/rebuild.request" -nt "$marker" ]; then
            echo "[noads] UI requested rebuild."
            rebuild_needed=1
        elif [ "$REBUILD_INTERVAL" -gt 0 ] && [ $((now - last_periodic)) -ge "$REBUILD_INTERVAL" ]; then
            echo "[noads] Scheduled rebuild interval elapsed."
            rebuild_needed=1
            last_periodic=$now
        fi

        if [ "$rebuild_needed" -eq 1 ]; then
            touch "$marker"
            run_builder
        fi
    done
) &
WATCHER_PID=$!

term_handler() {
    echo "[noads] Shutting down..."
    kill -TERM "$WATCHER_PID" 2>/dev/null || true
    if [ -n "$COREDNS_PID" ]; then
        kill -TERM "$COREDNS_PID" 2>/dev/null || true
        wait "$COREDNS_PID" 2>/dev/null || true
    fi
    exit 0
}

trap 'term_handler' TERM INT

/usr/local/bin/coredns -conf "$NOADS_CONFIG" "$@" &
COREDNS_PID=$!

wait "$COREDNS_PID"
status=$?
kill -TERM "$WATCHER_PID" 2>/dev/null || true
exit $status
