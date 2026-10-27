#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/bin/noads-builder
UNITS=/etc/systemd/system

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

# 2. Directory for the optional extra.domains file
install -d -m 0755 /etc/coredns/noads
echo "✓ Created /etc/coredns/noads (put extra.domains here if you want one)"

# 3. Systemd units. Local changes belong in a drop-in
#    (systemctl edit noads-builder.service), which this does not touch.
install -d -m 0755 "$UNITS"
install -m 0644 "$DIR/systemd/noads-builder.service" "$UNITS/noads-builder.service"
install -m 0644 "$DIR/systemd/noads-builder.timer" "$UNITS/noads-builder.timer"
echo "✓ Installed $UNITS/noads-builder.service and noads-builder.timer"

# 4. Reload
if command -v systemctl >/dev/null 2>&1; then
	systemctl daemon-reload
	if systemctl is-enabled --quiet noads-builder.timer 2>/dev/null; then
		echo "✓ noads-builder.timer is enabled"
	else
		echo "ℹ  Timer is not enabled. Enable with: systemctl enable --now noads-builder.timer"
	fi
	echo "ℹ  To build now: systemctl start noads-builder.service"
fi

echo "Done."
