#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/bin/noads-builder
UNITS=/etc/systemd/system
STATE=/var/lib/coredns/noads
OLD_EXTRA=/etc/coredns/noads/extra.domains

diff_file() {
	target="$1"
	incoming="$2"
	label="$3"
	if [ -f "$target" ]; then
		if diff -u "$target" "$incoming" >/dev/null 2>&1; then
			echo "✓ $label is up to date"
		else
			echo "--- $label ($target vs $incoming) ---"
			diff -u "$target" "$incoming" || true
			echo ""
		fi
	else
		echo "+ $label ($target does not exist; will be created)"
	fi
}

if [ "$1" = "--diff" ]; then
	echo "=== Checking noads-builder differences ==="
	echo ""
	if [ -x "$BIN" ]; then
		cur=$("$BIN" -version 2>/dev/null || echo "unknown")
		new=$("$DIR/bin/noads-builder" -version 2>/dev/null || echo "unknown")
		if cmp -s "$BIN" "$DIR/bin/noads-builder"; then
			echo "✓ Binary $BIN is up to date ($cur)"
		else
			echo "• Binary $BIN: installed=$cur -> incoming=$new"
		fi
	else
		echo "+ Binary $BIN does not exist"
	fi
	diff_file "$UNITS/noads-builder.service" "$DIR/systemd/noads-builder.service" "Systemd service"
	diff_file "$UNITS/noads-builder.timer" "$DIR/systemd/noads-builder.timer" "Systemd timer"
	diff_file "$UNITS/noads-builder.path" "$DIR/systemd/noads-builder.path" "Systemd path unit"
	if [ -f "$OLD_EXTRA" ] && [ ! -e "$STATE/extra.domains" ]; then
		echo "• $OLD_EXTRA will be copied to $STATE/extra.domains"
	fi
	if [ ! -e "$STATE/rebuild.request" ]; then
		echo "+ $STATE/rebuild.request will be created"
	fi
	if [ -f "/etc/coredns/noads_password" ]; then
		echo "✓ Web UI password file /etc/coredns/noads_password exists"
	else
		echo "• Web UI password is not configured (/etc/coredns/noads_password does not exist)"
	fi
	if command -v systemctl >/dev/null 2>&1; then
		if ! systemctl is-enabled --quiet noads-builder.timer 2>/dev/null; then
			echo "• noads-builder.timer is not enabled: no scheduled rebuilds"
		fi
		if ! systemctl is-enabled --quiet noads-builder.path 2>/dev/null; then
			echo "• noads-builder.path is not enabled: the web UI's Rebuild button does nothing"
		fi
	fi
	exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
	echo "Error: installation requires root privileges. Please run with sudo." >&2
	exit 1
fi

echo "Installing noads-builder..."

# 1. Binary
install -d -m 0755 /usr/local/bin
install -m 0755 "$DIR/bin/noads-builder" "$BIN"
echo "✓ Installed $BIN"

# 2. State directory, owned by coredns so CoreDNS can edit the domain lists and
#    request rebuilds. systemd's StateDirectory= would create it too, but only
#    on the first build.
if id coredns >/dev/null 2>&1; then
	install -d -m 0755 -o coredns -g coredns "$STATE"
else
	install -d -m 0755 "$STATE"
	echo "⚠  User coredns does not exist; create it and chown $STATE to it"
fi
echo "✓ Created $STATE"
# extra.domains used to live in /etc/coredns/noads. Copy it once; the old
# file is left in place but no longer read.
if [ -f "$OLD_EXTRA" ] && [ ! -e "$STATE/extra.domains" ]; then
	cp -p "$OLD_EXTRA" "$STATE/extra.domains"
	if id coredns >/dev/null 2>&1; then
		chown coredns:coredns "$STATE/extra.domains"
	fi
	echo "✓ Copied $OLD_EXTRA to $STATE/extra.domains (the old file is no longer used)"
fi
# rebuild.request must exist before noads-builder.path starts: when it is
# missing, systemd watches the directory instead and can miss the first
# request. It is created empty; the web UI ignores an empty file.
if [ ! -e "$STATE/rebuild.request" ]; then
	if id coredns >/dev/null 2>&1; then
		install -m 0644 -o coredns -g coredns /dev/null "$STATE/rebuild.request"
	else
		install -m 0644 /dev/null "$STATE/rebuild.request"
	fi
	echo "✓ Created $STATE/rebuild.request"
fi

# 3. Systemd units. Local changes belong in a drop-in
#    (systemctl edit noads-builder.service), which this does not touch.
install -d -m 0755 "$UNITS"
install -m 0644 "$DIR/systemd/noads-builder.service" "$UNITS/noads-builder.service"
install -m 0644 "$DIR/systemd/noads-builder.timer" "$UNITS/noads-builder.timer"
install -m 0644 "$DIR/systemd/noads-builder.path" "$UNITS/noads-builder.path"
echo "✓ Installed $UNITS/noads-builder.service, .timer and .path"

# 4. Reload
if command -v systemctl >/dev/null 2>&1; then
	systemctl daemon-reload
	# An enabled unit only starts at boot, so start (or, for the path unit,
	# restart to pick up the new file) the ones that are enabled.
	if systemctl is-enabled --quiet noads-builder.timer 2>/dev/null; then
		systemctl start noads-builder.timer
		echo "✓ noads-builder.timer is enabled and running"
	else
		echo "ℹ  Timer is not enabled. Enable with: systemctl enable --now noads-builder.timer"
	fi
	if systemctl is-enabled --quiet noads-builder.path 2>/dev/null; then
		systemctl restart noads-builder.path
		echo "✓ noads-builder.path is enabled and running"
	else
		echo "ℹ  Rebuild on request is not enabled. Enable with: systemctl enable --now noads-builder.path"
	fi
	echo "ℹ  To build now: systemctl start noads-builder.service"
fi

# 5. Password configuration check & guidance
PW_FILE="/etc/coredns/noads_password"
pw_configured=0
if command -v systemctl >/dev/null 2>&1; then
	svc_cat=$(systemctl cat coredns.service 2>/dev/null || true)
	if echo "$svc_cat" | grep -q "LoadCredential=noads_password"; then
		echo "✓ Web UI password configured in coredns.service (LoadCredential)"
		pw_configured=1
	elif echo "$svc_cat" | grep -q "SetCredential=noads_password"; then
		echo "✓ Web UI password configured in coredns.service (SetCredential)"
		pw_configured=1
	elif echo "$svc_cat" | grep -q "NOADS_PASSWORD"; then
		echo "✓ Web UI password configured in coredns.service (Environment)"
		pw_configured=1
	fi
fi

if [ -f "$PW_FILE" ]; then
	perms=$(stat -c "%a" "$PW_FILE" 2>/dev/null || true)
	case "$perms" in
		*77|*66|*44|*7|*6|*4)
			echo "⚠  $PW_FILE is readable by other users (mode $perms). Recommend: chmod 0600 $PW_FILE"
			;;
	esac
	if [ "$pw_configured" -eq 0 ]; then
		echo "ℹ  $PW_FILE exists, but coredns.service is not configured to load it."
		echo "   Enable it with: systemctl edit coredns.service"
		echo "     [Service]"
		echo "     LoadCredential=noads_password:$PW_FILE"
	fi
elif [ "$pw_configured" -eq 0 ]; then
	echo "ℹ  Web UI password is not configured (open access)."
	echo "   To protect the web UI with a password:"
	echo "     1. install -d -m 0755 /etc/coredns"
	echo "     2. echo \"your-secret\" > $PW_FILE && chmod 0600 $PW_FILE"
	echo "     3. systemctl edit coredns.service"
	echo "        [Service]"
	echo "        LoadCredential=noads_password:$PW_FILE"
fi

echo "Done."
