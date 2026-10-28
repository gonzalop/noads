#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/bin/noads-builder
UNITS=/etc/systemd/system
STATE=/var/lib/coredns/noads
ENV_FILE=/etc/coredns/noads.env
PW_FILE=/etc/coredns/noads_password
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

detect_system_state() {
	COREDNS_ACTIVE=0
	COREDNS_ENABLED=0
	BUILDER_TIMER_ACTIVE=0
	BUILDER_PATH_ACTIVE=0
	CONTAINER_ACTIVE=0
	CONTAINER_ENABLED=0
	CURRENT_MODE="none"

	if command -v systemctl >/dev/null 2>&1; then
		if systemctl is-active --quiet coredns.service 2>/dev/null; then
			COREDNS_ACTIVE=1
		fi
		if systemctl is-enabled --quiet coredns.service 2>/dev/null; then
			COREDNS_ENABLED=1
		fi
		if systemctl is-active --quiet noads-builder.timer 2>/dev/null; then
			BUILDER_TIMER_ACTIVE=1
		fi
		if systemctl is-active --quiet noads-builder.path 2>/dev/null; then
			BUILDER_PATH_ACTIVE=1
		fi
		if systemctl is-active --quiet noads-container.service 2>/dev/null; then
			CONTAINER_ACTIVE=1
		fi
		if systemctl is-enabled --quiet noads-container.service 2>/dev/null; then
			CONTAINER_ENABLED=1
		fi
	fi

	CONTAINER_ENGINE=""
	if command -v podman >/dev/null 2>&1; then
		CONTAINER_ENGINE="podman"
	elif command -v docker >/dev/null 2>&1; then
		CONTAINER_ENGINE="docker"
	fi

	CONTAINER_IMAGE_FOUND=0
	if [ -n "$CONTAINER_ENGINE" ]; then
		if $CONTAINER_ENGINE image inspect noads:latest >/dev/null 2>&1; then
			CONTAINER_IMAGE_FOUND=1
		fi
	fi

	if [ "$CONTAINER_ACTIVE" -eq 1 ] || [ "$CONTAINER_ENABLED" -eq 1 ]; then
		CURRENT_MODE="container"
	elif [ "$COREDNS_ACTIVE" -eq 1 ] || [ "$COREDNS_ENABLED" -eq 1 ] || [ "$BUILDER_TIMER_ACTIVE" -eq 1 ] || [ -x "$BIN" ]; then
		CURRENT_MODE="bare-metal"
	fi
}

print_status() {
	echo "=== Current System Status ==="
	case "$CURRENT_MODE" in
		container)
			echo "• Active mode: Container (noads-container.service)"
			;;
		bare-metal)
			echo "• Active mode: Bare-metal (CoreDNS / noads-builder on host)"
			;;
		none)
			echo "• Active mode: Not installed"
			;;
	esac

	if [ "$COREDNS_ACTIVE" -eq 1 ]; then
		echo "  - coredns.service: running"
	elif [ "$COREDNS_ENABLED" -eq 1 ]; then
		echo "  - coredns.service: enabled (stopped)"
	fi
	if [ "$BUILDER_TIMER_ACTIVE" -eq 1 ]; then
		echo "  - noads-builder.timer: active"
	fi
	if [ "$BUILDER_PATH_ACTIVE" -eq 1 ]; then
		echo "  - noads-builder.path: active"
	fi
	if [ "$CONTAINER_ACTIVE" -eq 1 ]; then
		echo "  - noads-container.service: running"
	elif [ "$CONTAINER_ENABLED" -eq 1 ]; then
		echo "  - noads-container.service: enabled (stopped)"
	fi

	if [ -n "$CONTAINER_ENGINE" ]; then
		if [ "$CONTAINER_IMAGE_FOUND" -eq 1 ]; then
			echo "  - Container image: noads:latest present ($CONTAINER_ENGINE)"
		else
			echo "  - Container image: noads:latest not found in $CONTAINER_ENGINE (build with 'make container')"
		fi
	fi
	echo ""
}

# Parse command line options
IS_DIFF=0
IS_STATUS=0
TARGET_MODE=""

for arg in "$@"; do
	case "$arg" in
		--diff)
			IS_DIFF=1
			;;
		--status)
			IS_STATUS=1
			;;
		--container|--mode=container)
			TARGET_MODE="container"
			;;
		--bare-metal|--mode=bare-metal)
			TARGET_MODE="bare-metal"
			;;
		-h|--help)
			cat << 'EOF'
Usage: ./install.sh [OPTIONS]

Install, upgrade, or switch noads setup between bare-metal and container.

Options:
  --container        Install or switch to systemd+podman container setup
  --bare-metal       Install or switch to bare-metal setup (host coredns + builder)
  --diff             Show what would change without modifying the system
  --status           Show current system installation state and exit
  -h, --help         Show this help message
EOF
			exit 0
			;;
		*)
			echo "Unknown option: $arg" >&2
			echo "Run './install.sh --help' for usage." >&2
			exit 1
			;;
	esac
done

detect_system_state

if [ "$IS_STATUS" -eq 1 ]; then
	print_status
	exit 0
fi

# Determine default target mode if not explicitly set
if [ -z "$TARGET_MODE" ]; then
	if [ "$CURRENT_MODE" = "container" ]; then
		TARGET_MODE="container"
	else
		TARGET_MODE="bare-metal"
	fi
fi

# Handle --diff mode
if [ "$IS_DIFF" -eq 1 ]; then
	print_status
	echo "=== Target: $TARGET_MODE setup ==="
	echo ""

	if [ "$TARGET_MODE" = "container" ]; then
		if [ "$CURRENT_MODE" = "bare-metal" ]; then
			echo "• Switching to container will stop and disable bare-metal services:"
			[ "$COREDNS_ACTIVE" -eq 1 ] && echo "  - coredns.service"
			[ "$BUILDER_TIMER_ACTIVE" -eq 1 ] && echo "  - noads-builder.timer"
			[ "$BUILDER_PATH_ACTIVE" -eq 1 ] && echo "  - noads-builder.path"
		fi
		diff_file "$UNITS/noads-container.service" "$DIR/systemd/noads-container.service" "Container systemd service"
		if [ -f "$ENV_FILE" ]; then
			echo "✓ Configuration file $ENV_FILE exists"
		else
			echo "+ Configuration file $ENV_FILE will be created"
		fi
		if [ "$CONTAINER_IMAGE_FOUND" -eq 0 ]; then
			echo "⚠ Image 'noads:latest' not found; run 'make container' first"
		fi
	else
		if [ "$CURRENT_MODE" = "container" ]; then
			echo "• Switching to bare-metal will stop and disable noads-container.service"
		fi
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
		if [ -f "$PW_FILE" ]; then
			echo "✓ Web UI password file $PW_FILE exists"
		else
			echo "• Web UI password is not configured ($PW_FILE does not exist)"
		fi
	fi
	exit 0
fi

# Root check for installation
if [ "$(id -u)" -ne 0 ]; then
	echo "Error: installation requires root privileges. Please run with sudo." >&2
	exit 1
fi

print_status

# ==============================================================================
# Container Setup
# ==============================================================================
if [ "$TARGET_MODE" = "container" ]; then
	echo "Installing noads in container mode (systemd + podman/docker)..."

	# Stop and disable bare-metal services if switching
	if [ "$CURRENT_MODE" = "bare-metal" ]; then
		echo "• Disabling bare-metal services to prevent port 53 conflicts..."
		if command -v systemctl >/dev/null 2>&1; then
			systemctl stop coredns.service noads-builder.timer noads-builder.path 2>/dev/null || true
			systemctl disable coredns.service noads-builder.timer noads-builder.path 2>/dev/null || true
		fi
		echo "✓ Stopped and disabled host CoreDNS and noads-builder units"
	fi

	# 1. State directory
	install -d -m 0755 "$STATE"
	echo "✓ Ensured state directory $STATE exists"

	# 2. Configuration file /etc/coredns/noads.env
	install -d -m 0755 /etc/coredns
	if [ ! -f "$ENV_FILE" ]; then
		env_src="$DIR/noads.env.example"
		[ ! -f "$env_src" ] && env_src="$DIR/systemd/noads.env.example"
		if [ -f "$env_src" ]; then
			install -m 0600 "$env_src" "$ENV_FILE"
		else
			install -m 0600 /dev/null "$ENV_FILE"
			cat << 'EOF' > "$ENV_FILE"
# /etc/coredns/noads.env - Configuration for noads container
NOADS_PASSWORD=
UPSTREAM_PRIMARY=cloudflare
UPSTREAM_SECONDARY=quad9
REBUILD_INTERVAL=604800
EOF
		fi

		# Migrate password from bare-metal secret file if present
		if [ -f "$PW_FILE" ]; then
			pw=$(head -n 1 "$PW_FILE" | tr -d '\r\n')
			if [ -n "$pw" ]; then
				sed -i "s|^NOADS_PASSWORD=.*|NOADS_PASSWORD=$pw|" "$ENV_FILE"
				echo "✓ Migrated password from $PW_FILE into $ENV_FILE"
			fi
		fi
		echo "✓ Created $ENV_FILE (mode 0600)"
	else
		echo "✓ Kept existing configuration $ENV_FILE"
	fi

	# 3. Install container unit
	install -d -m 0755 "$UNITS"
	install -m 0644 "$DIR/systemd/noads-container.service" "$UNITS/noads-container.service"
	echo "✓ Installed $UNITS/noads-container.service"

	# 4. Check image
	if [ "$CONTAINER_IMAGE_FOUND" -eq 0 ]; then
		echo "⚠  Container image 'noads:latest' was not found in $CONTAINER_ENGINE."
		echo "   Run 'make container' or 'podman build -t noads .' to build the image."
	fi

	# 5. Reload and start
	if command -v systemctl >/dev/null 2>&1; then
		systemctl daemon-reload
		systemctl enable --now noads-container.service
		echo "✓ Enabled and started noads-container.service"
		if systemctl is-active --quiet noads-container.service; then
			echo "✓ noads-container is active and running"
		fi
	fi

	echo ""
	echo "Container installation complete."
	if grep -E -q '^NOADS_PASSWORD=..*' "$ENV_FILE" 2>/dev/null; then
		echo "✓ Web UI password configured in $ENV_FILE"
	else
		echo "ℹ  Web UI password is not configured in $ENV_FILE (open access)."
		echo "   To set a password, edit $ENV_FILE (mode 0600):"
		echo "     NOADS_PASSWORD=your-secret"
		echo "   and restart: systemctl restart noads-container.service"
	fi
	echo "To switch back to bare-metal anytime: ./install.sh --bare-metal"
	exit 0
fi

# ==============================================================================
# Bare-Metal Setup
# ==============================================================================
echo "Installing noads in bare-metal mode..."

# Stop and disable container service if switching
if [ "$CURRENT_MODE" = "container" ]; then
	echo "• Disabling container service to prevent port 53 conflicts..."
	if command -v systemctl >/dev/null 2>&1; then
		systemctl stop noads-container.service 2>/dev/null || true
		systemctl disable noads-container.service 2>/dev/null || true
	fi
	echo "✓ Stopped and disabled noads-container.service"
fi

# 1. Binary
install -d -m 0755 /usr/local/bin
install -m 0755 "$DIR/bin/noads-builder" "$BIN"
echo "✓ Installed $BIN"

# 2. State directory
if id coredns >/dev/null 2>&1; then
	install -d -m 0755 -o coredns -g coredns "$STATE"
else
	install -d -m 0755 "$STATE"
	echo "⚠  User coredns does not exist; create it and chown $STATE to it"
fi
echo "✓ Created $STATE"

if [ -f "$OLD_EXTRA" ] && [ ! -e "$STATE/extra.domains" ]; then
	cp -p "$OLD_EXTRA" "$STATE/extra.domains"
	if id coredns >/dev/null 2>&1; then
		chown coredns:coredns "$STATE/extra.domains"
	fi
	echo "✓ Copied $OLD_EXTRA to $STATE/extra.domains"
fi

if [ ! -e "$STATE/rebuild.request" ]; then
	if id coredns >/dev/null 2>&1; then
		install -m 0644 -o coredns -g coredns /dev/null "$STATE/rebuild.request"
	else
		install -m 0644 /dev/null "$STATE/rebuild.request"
	fi
	echo "✓ Created $STATE/rebuild.request"
fi

# 3. Units
install -d -m 0755 "$UNITS"
install -m 0644 "$DIR/systemd/noads-builder.service" "$UNITS/noads-builder.service"
install -m 0644 "$DIR/systemd/noads-builder.timer" "$UNITS/noads-builder.timer"
install -m 0644 "$DIR/systemd/noads-builder.path" "$UNITS/noads-builder.path"
echo "✓ Installed $UNITS/noads-builder.service, .timer and .path"

# 4. Reload and start units
if command -v systemctl >/dev/null 2>&1; then
	systemctl daemon-reload
	if systemctl is-enabled --quiet noads-builder.timer 2>/dev/null; then
		systemctl start noads-builder.timer
		echo "✓ noads-builder.timer is enabled and running"
	else
		systemctl enable --now noads-builder.timer
		echo "✓ Enabled and started noads-builder.timer"
	fi
	if systemctl is-enabled --quiet noads-builder.path 2>/dev/null; then
		systemctl restart noads-builder.path
		echo "✓ noads-builder.path is enabled and running"
	else
		systemctl enable --now noads-builder.path
		echo "✓ Enabled and started noads-builder.path"
	fi

	# Restart or start host coredns if present
	if systemctl list-unit-files coredns.service 2>/dev/null | grep -q "coredns.service"; then
		systemctl enable --now coredns.service 2>/dev/null || true
		echo "✓ Ensured coredns.service is enabled and running"
	fi
fi

# 5. Password configuration check & guidance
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
	echo "     2. install -m 0600 /dev/null $PW_FILE && echo \"your-secret\" > $PW_FILE"
	echo "     3. systemctl edit coredns.service"
	echo "        [Service]"
	echo "        LoadCredential=noads_password:$PW_FILE"
fi

echo ""
echo "Done."
echo "ℹ  Tip: You can switch to a container setup anytime with: ./install.sh --container"
