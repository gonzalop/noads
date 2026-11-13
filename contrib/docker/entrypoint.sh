#!/bin/sh
set -e

NOADS_DIR="${NOADS_DIR:-/var/lib/coredns/noads}"
NOADS_CACHE="${NOADS_CACHE:-/var/cache/noads}"
NOADS_CONFIG="${NOADS_CONFIG:-/etc/coredns/Corefile}"
# Periodic rebuild interval in seconds. Defaults to 7 days (604800s). Set to 0 to disable.
REBUILD_INTERVAL="${REBUILD_INTERVAL:-604800}"
# Generated upstream configuration, imported by the Corefile. It is under
# /run so the container's root filesystem can be read-only.
NOADS_RUN="${NOADS_RUN:-/run/noads}"
# CoreDNS and the builder run as this user when the container starts as root.
NOADS_USER="${NOADS_USER:-noads}"

mkdir -p "$NOADS_DIR" "$NOADS_DIR/lists" "$NOADS_CACHE" "$NOADS_RUN"

if [ "$(id -u)" -eq 0 ]; then
    # Runs a command as NOADS_USER, with no capabilities.
    as_user() {
        setpriv --reuid="$NOADS_USER" --regid="$NOADS_USER" --clear-groups --inh-caps=-all -- "$@"
    }
    # The same, keeping only the capability to bind ports below 1024.
    as_user_bind() {
        setpriv --reuid="$NOADS_USER" --regid="$NOADS_USER" --clear-groups \
            --inh-caps=-all,+net_bind_service --ambient-caps=-all,+net_bind_service -- "$@"
    }
else
    # Started as a non-root user (--user): run everything as that user.
    as_user() { "$@"; }
    as_user_bind() { "$@"; }
fi

# Volumes from older images belong to root. Give them to NOADS_USER, which
# CoreDNS and the builder run as. Files below are then created as that user
# too, so root needs no access to them (the unit drops CAP_DAC_OVERRIDE).
if [ "$(id -u)" -eq 0 ]; then
    # -depth: a directory is handed over after its contents, while root can
    # still enter it.
    find "$NOADS_DIR" "$NOADS_CACHE" -depth ! -user "$NOADS_USER" -exec chown "$NOADS_USER:$NOADS_USER" {} +
fi

validate_upstream_target() {
    target="$1"
    [ -z "$target" ] && return 1
    stripped="$target"
    case "$target" in
        # The schemes CoreDNS's forward plugin accepts (https:// needs a path).
        tls://*|quic://*|dns://*)
            stripped="${target#*://}"
            ;;
    esac
    case "$stripped" in
        # "]" first in the bracket, unescaped: busybox 1.37 ends the bracket
        # at "\]", which made this accept anything.
        ""|*[!]a-zA-Z0-9._:[%-]*) return 1 ;;
    esac
    return 0
}

validate_custom_upstream() {
    targets="$1"
    count=0
    for t in $targets; do
        count=$((count + 1))
        if ! validate_upstream_target "$t"; then
            return 1
        fi
    done
    [ "$count" -gt 0 ] || return 1
    return 0
}

# Expand a preset or custom upstream target list, attaching %<sni> to
# tls:// and quic:// entries when a TLS servername is given.
resolve_upstream_targets() {
    label="$1"
    target="$2"
    sni="$3"

    case "$target" in
        none|"")
            RESOLVED_TARGETS=""
            ;;
        cloudflare)
            RESOLVED_TARGETS="tls://1.1.1.2%cloudflare-dns.com tls://1.0.0.2%cloudflare-dns.com"
            ;;
        quad9)
            RESOLVED_TARGETS="tls://9.9.9.9%dns.quad9.net tls://149.112.112.112%dns.quad9.net"
            ;;
        google)
            RESOLVED_TARGETS="tls://8.8.8.8%dns.google tls://8.8.4.4%dns.google"
            ;;
        *)
            if ! validate_custom_upstream "$target"; then
                echo "[noads] ERROR: Invalid $label upstream: \"$target\"" >&2
                echo "[noads] Expected presets (cloudflare, quad9, google, none) or valid IP/protocol targets." >&2
                exit 1
            fi
            if [ -n "$sni" ]; then
                case "$sni" in
                    *[!a-zA-Z0-9.-]*)
                        echo "[noads] ERROR: Invalid TLS servername for $label: \"$sni\"" >&2
                        exit 1
                        ;;
                esac
            fi
            RESOLVED_TARGETS=""
            warned_no_sni=0
            for t in $target; do
                case "$t" in
                    tls://*|quic://*)
                        case "$t" in
                            *%*) ;;
                            *)
                                if [ -n "$sni" ]; then
                                    scheme="${t%%://*}"
                                    rest="${t#*://}"
                                    case "$rest" in
                                        \[*\]:*)
                                            addr="${rest%%]:*}"
                                            port="${rest#*]:}"
                                            t="${scheme}://${addr}%${sni}]:${port}"
                                            ;;
                                        \[*\])
                                            addr="${rest%]}"
                                            t="${scheme}://${addr}%${sni}]:853"
                                            ;;
                                        *:*)
                                            addr="${rest%%:*}"
                                            port="${rest#*:}"
                                            t="${scheme}://${addr}%${sni}:${port}"
                                            ;;
                                        *)
                                            t="${t}%${sni}"
                                            ;;
                                    esac
                                elif [ "$warned_no_sni" -eq 0 ]; then
                                    warned_no_sni=1
                                    echo "[noads] WARNING: Custom $label upstream uses tls:// or quic:// without TLS servername." >&2
                                    echo "[noads]          TLS verification against IP addresses may fail or be vulnerable to MITM." >&2
                                fi
                                ;;
                        esac
                        ;;
                esac
                RESOLVED_TARGETS="${RESOLVED_TARGETS:+$RESOLVED_TARGETS }$t"
            done
            ;;
    esac
}

# Interleave two space-separated target lists (p1 s1 p2 s2 ...) so sequential
# failover tries the alternate provider before a second IP on the same one.
interleave_targets() {
    p_rest="$1"
    s_rest="$2"
    INTERLEAVED=""
    while [ -n "$p_rest" ] || [ -n "$s_rest" ]; do
        if [ -n "$p_rest" ]; then
            p_item="${p_rest%% *}"
            case "$p_rest" in
                *" "*) p_rest="${p_rest#* }" ;;
                *) p_rest="" ;;
            esac
            INTERLEAVED="${INTERLEAVED:+$INTERLEAVED }$p_item"
        fi
        if [ -n "$s_rest" ]; then
            s_item="${s_rest%% *}"
            case "$s_rest" in
                *" "*) s_rest="${s_rest#* }" ;;
                *) s_rest="" ;;
            esac
            INTERLEAVED="${INTERLEAVED:+$INTERLEAVED }$s_item"
        fi
    done
}

# Reports whether a forward target points to a private, loopback, link-local,
# or local-domain resolver that may answer RFC 6303 reverse zones itself.
is_local_target() {
    t="$1"
    case "$t" in
        *://*) t="${t#*://}" ;;
    esac
    case "$t" in
        \[*)
            addr="${t#\[}"
            addr="${addr%%]*}"
            addr="${addr%%%*}"
            ;;
        *:*:*)
            addr="${t%%%*}"
            ;;
        *)
            addr="${t%%%*}"
            addr="${addr%%:*}"
            ;;
    esac
    case "$addr" in
        ::[fF][fF][fF][fF]:*) addr="${addr#::[fF][fF][fF][fF]:}" ;;
    esac
    addr="${addr%.}"
    case "$addr" in
        *:*)
            case "$addr" in
                ::1|[fF][cCdD]*|[fF][eE][89aAbB]*) return 0 ;;
                *) return 1 ;;
            esac
            ;;
        10.*|127.*|169.254.*|192.168.*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
        localhost|*.lan|*.local|*.home.arpa|*.internal) return 0 ;;
        *.*) return 1 ;;
        *) return 0 ;;
    esac
}

has_local_upstream() {
    for t in $1; do
        if is_local_target "$t"; then
            return 0
        fi
    done
    return 1
}

# Configure secure upstream DNS
configure_upstreams() {
    config_dir="$(dirname "$NOADS_CONFIG")"
    if [ -w "$config_dir" ] && [ ! -f "$config_dir/hosts" ]; then
        touch "$config_dir/hosts"
    fi

    primary="${UPSTREAM_PRIMARY:-${UPSTREAM_DNS:-cloudflare}}"
    primary_sni="${UPSTREAM_PRIMARY_TLS_SERVERNAME:-$UPSTREAM_TLS_SERVERNAME}"

    if [ -n "$UPSTREAM_SECONDARY" ]; then
        secondary="$UPSTREAM_SECONDARY"
    else
        case "$primary" in
            cloudflare) secondary="quad9" ;;
            quad9) secondary="cloudflare" ;;
            google) secondary="cloudflare" ;;
            *) secondary="none" ;;
        esac
    fi
    secondary_sni="${UPSTREAM_SECONDARY_TLS_SERVERNAME:-$UPSTREAM_TLS_SERVERNAME}"

    echo "[noads] Primary upstream: $primary"
    resolve_upstream_targets "primary" "$primary" "$primary_sni"
    primary_targets="$RESOLVED_TARGETS"

    echo "[noads] Secondary upstream: $secondary"
    resolve_upstream_targets "secondary" "$secondary" "$secondary_sni"
    secondary_targets="$RESOLVED_TARGETS"

    interleave_targets "$primary_targets" "$secondary_targets"
    if [ -z "$INTERLEAVED" ]; then
        echo "# Upstreams disabled" > "$NOADS_RUN/upstream.conf"
    else
        : > "$NOADS_RUN/upstream.conf"
        if ! has_local_upstream "$INTERLEAVED"; then
            cat << 'EOF' >> "$NOADS_RUN/upstream.conf"
template IN ANY 10.in-addr.arpa 16.172.in-addr.arpa 17.172.in-addr.arpa 18.172.in-addr.arpa 19.172.in-addr.arpa 20.172.in-addr.arpa 21.172.in-addr.arpa 22.172.in-addr.arpa 23.172.in-addr.arpa 24.172.in-addr.arpa 25.172.in-addr.arpa 26.172.in-addr.arpa 27.172.in-addr.arpa 28.172.in-addr.arpa 29.172.in-addr.arpa 30.172.in-addr.arpa 31.172.in-addr.arpa 168.192.in-addr.arpa 254.169.in-addr.arpa c.f.ip6.arpa d.f.ip6.arpa 8.e.f.ip6.arpa 9.e.f.ip6.arpa a.e.f.ip6.arpa b.e.f.ip6.arpa {
    rcode NXDOMAIN
    authority "{{ .Zone }} 3600 IN SOA localhost. nobody.invalid. (1 3600 1200 604800 3600)"
}

EOF
        fi
        cat << EOF >> "$NOADS_RUN/upstream.conf"
forward . $INTERLEAVED {
    policy sequential
    max_fails 3
    health_check 5s
}
EOF
    fi
}

configure_password() {
    # If NOADS_PASSWORD is set in environment, that takes precedence
    if [ -n "$NOADS_PASSWORD" ]; then
        return 0
    fi

    # If $NOADS_DIR/password exists, keep it
    if [ -f "$NOADS_DIR/password" ]; then
        return 0
    fi

    # Auto-generate a legible 16-character password into the persistent state volume
    pw=$(tr -dc '23456789abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ' < /dev/urandom 2>/dev/null | head -c 16 || true)
    if [ -n "$pw" ]; then
        as_user sh -c 'umask 077 && echo "$1" > "$2"' sh "$pw" "$NOADS_DIR/password"
        echo ""
        echo "[noads] ────────────────────────────────────────────────────────"
        echo "[noads] Generated Web UI Password:  $pw"
        echo "[noads] Saved to persistent file:   $NOADS_DIR/password"
        echo "[noads] ────────────────────────────────────────────────────────"
        echo ""
    fi
}

configure_password
configure_upstreams

# Ensure rebuild.request exists so UI status checks don't fail
if [ ! -e "$NOADS_DIR/rebuild.request" ]; then
    as_user touch "$NOADS_DIR/rebuild.request"
fi

run_builder() {
    echo "[noads] Running blocklist builder..."
    as_user /usr/local/bin/noads-builder \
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

# The request's modification time, to the nanosecond. "test -nt" compares
# whole seconds in busybox, which misses a request made in the same second
# a build starts.
request="$NOADS_DIR/rebuild.request"
request_time() { stat -c %y "$request" 2>/dev/null || true; }

# Background watcher for UI rebuild requests and periodic updates
(
    last_periodic=$(date +%s)
    # Requests made before this start are not acted on.
    last_request=$(request_time)
    while true; do
        sleep 5
        now=$(date +%s)
        rebuild_needed=0
        current=$(request_time)

        if [ -s "$request" ] && [ "$current" != "$last_request" ]; then
            echo "[noads] UI requested rebuild."
            last_request=$current
            rebuild_needed=1
        elif [ "$REBUILD_INTERVAL" -gt 0 ] && [ $((now - last_periodic)) -ge "$REBUILD_INTERVAL" ]; then
            echo "[noads] Scheduled rebuild interval elapsed."
            rebuild_needed=1
            last_periodic=$now
        fi

        if [ "$rebuild_needed" -eq 1 ]; then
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

as_user_bind /usr/local/bin/coredns -conf "$NOADS_CONFIG" "$@" &
COREDNS_PID=$!

wait "$COREDNS_PID"
status=$?
kill -TERM "$WATCHER_PID" 2>/dev/null || true
exit $status
