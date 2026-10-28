#!/bin/sh
set -e

NOADS_DIR="${NOADS_DIR:-/var/lib/coredns/noads}"
NOADS_CACHE="${NOADS_CACHE:-/var/cache/noads}"
NOADS_CONFIG="${NOADS_CONFIG:-/etc/coredns/Corefile}"
# Periodic rebuild interval in seconds. Defaults to 7 days (604800s). Set to 0 to disable.
REBUILD_INTERVAL="${REBUILD_INTERVAL:-604800}"

mkdir -p "$NOADS_DIR" "$NOADS_CACHE"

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
