#!/bin/sh
set -e

DIR="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/bin/noads-builder
BUILDER_SRC="$DIR/bin/noads-builder"
[ ! -f "$BUILDER_SRC" ] && [ -f "$DIR/../bin/noads-builder" ] && BUILDER_SRC="$DIR/../bin/noads-builder"
[ ! -f "$BUILDER_SRC" ] && [ -f "$DIR/cmd/builder/builder" ] && BUILDER_SRC="$DIR/cmd/builder/builder"
[ ! -f "$BUILDER_SRC" ] && [ -f "$DIR/../cmd/builder/builder" ] && BUILDER_SRC="$DIR/../cmd/builder/builder"

COREDNS_BIN=/usr/local/bin/coredns
COREDNS_SRC="$DIR/bin/coredns"
[ ! -f "$COREDNS_SRC" ] && [ -f "$DIR/coredns" ] && COREDNS_SRC="$DIR/coredns"
[ ! -f "$COREDNS_SRC" ] && [ -f "$DIR/../coredns" ] && COREDNS_SRC="$DIR/../coredns"

COREFILE=/etc/coredns/Corefile
HOSTS_FILE=/etc/coredns/hosts
UNITS=/etc/systemd/system
STATE=/var/lib/coredns/noads
ENV_FILE=/etc/coredns/noads.env
PW_FILE="$STATE/password"
OLD_PW_FILE=/etc/coredns/noads_password

generate_password_if_needed() {
	# Copied, not moved: a LoadCredential= drop-in may still point at the
	# old file, and systemd fails to start the unit if it is gone.
	if [ -f "$OLD_PW_FILE" ] && [ ! -f "$PW_FILE" ]; then
		cp "$OLD_PW_FILE" "$PW_FILE"
		echo "✓ Copied $OLD_PW_FILE to $PW_FILE; remove the old file once nothing uses it"
	fi

	if [ -f "$PW_FILE" ]; then
		# CoreDNS runs as coredns and does not start the web UI if it cannot
		# read this file, e.g. one created by root.
		if id coredns >/dev/null 2>&1; then
			chown coredns:coredns "$PW_FILE"
		fi
		chmod 0600 "$PW_FILE"
		echo "✓ Web UI password file exists: $PW_FILE"
		return 0
	fi

	pw=$(tr -dc '23456789abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ' < /dev/urandom 2>/dev/null | head -c 16 || true)
	if [ -n "$pw" ]; then
		if id coredns >/dev/null 2>&1; then
			install -m 0600 -o coredns -g coredns /dev/null "$PW_FILE"
		else
			install -m 0600 /dev/null "$PW_FILE"
		fi
		echo "$pw" > "$PW_FILE"
		echo ""
		echo "┌────────────────────────────────────────────────────────┐"
		echo "│ Generated Web UI Password:  $pw"
		echo "│ Saved to: $PW_FILE"
		echo "└────────────────────────────────────────────────────────┘"
		echo ""
	fi
}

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

check_port53() {
	if command -v ss >/dev/null 2>&1; then
		listeners=$(ss -H -tulnp 'sport = :53' 2>/dev/null || true)
		if [ -n "$listeners" ]; then
			# Ignore our own running coredns or container runtime listeners.
			other=$(printf '%s\n' "$listeners" | grep -vE 'coredns|podman|conmon|docker-proxy|rootlessport' || true)
			if [ -n "$other" ]; then
				echo ""
				echo "⚠  Port 53 appears to be in use by another process:"
				printf '%s\n' "$other" | sed 's/^/   /'
				echo "   If systemd-resolved is holding port 53, disable its stub listener"
				echo "   (DNSStubListener=no in /etc/systemd/resolved.conf) before starting noads."
				echo ""
				return 0
			fi
		fi
	fi
	if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
		if [ -f /run/systemd/resolve/stub-resolv.conf ] && grep -q '127.0.0.53' /etc/resolv.conf 2>/dev/null; then
			echo ""
			echo "⚠  systemd-resolved appears to be active and may hold port 53."
			echo "   If noads fails to bind port 53, set DNSStubListener=no in"
			echo "   /etc/systemd/resolved.conf and restart systemd-resolved."
			echo ""
		fi
	fi
}

# Parse command line options
IS_DIFF=0
IS_STATUS=0
IS_UNINSTALL=0
TARGET_MODE=""

for arg in "$@"; do
	case "$arg" in
		--diff)
			IS_DIFF=1
			;;
		--status)
			IS_STATUS=1
			;;
		--uninstall)
			IS_UNINSTALL=1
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

Install, upgrade, switch, or uninstall noads (bare-metal or container).

Options:
  --container        Install or switch to systemd+podman container setup
  --bare-metal       Install or switch to bare-metal setup (host coredns + builder)
  --uninstall        Stop/disable services and remove binaries and systemd units
                     (keeps /etc/coredns and /var/lib/coredns/noads intact)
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
		if [ -f "$PW_FILE" ]; then
			echo "✓ Web UI password file $PW_FILE exists"
		else
			echo "+ Web UI password file $PW_FILE will be generated"
		fi
		if [ "$CONTAINER_IMAGE_FOUND" -eq 0 ]; then
			echo "⚠ Image 'noads:latest' not found; run 'make container' first"
		fi
	else
		if [ "$CURRENT_MODE" = "container" ]; then
			echo "• Switching to bare-metal will stop and disable noads-container.service"
		fi
		# CoreDNS binary
		if [ -x "$COREDNS_BIN" ]; then
			cur=$("$COREDNS_BIN" -version 2>/dev/null || echo "unknown")
			if [ -f "$COREDNS_SRC" ]; then
				new=$("$COREDNS_SRC" -version 2>/dev/null || echo "unknown")
				if cmp -s "$COREDNS_BIN" "$COREDNS_SRC"; then
					echo "✓ Binary $COREDNS_BIN is up to date ($cur)"
				else
					echo "• Binary $COREDNS_BIN: installed=$cur -> incoming=$new"
				fi
			else
				echo "✓ Binary $COREDNS_BIN exists ($cur)"
			fi
		elif [ -f "$COREDNS_SRC" ]; then
			echo "+ Binary $COREDNS_BIN will be installed from $COREDNS_SRC"
		else
			echo "⚠ Binary $COREDNS_BIN does not exist and $COREDNS_SRC not found"
		fi

		# noads-builder binary
		if [ -x "$BIN" ]; then
			cur=$("$BIN" -version 2>/dev/null || echo "unknown")
			if [ -f "$BUILDER_SRC" ]; then
				new=$("$BUILDER_SRC" -version 2>/dev/null || echo "unknown")
				if cmp -s "$BIN" "$BUILDER_SRC"; then
					echo "✓ Binary $BIN is up to date ($cur)"
				else
					echo "• Binary $BIN: installed=$cur -> incoming=$new"
				fi
			else
				echo "✓ Binary $BIN exists ($cur)"
			fi
		elif [ -f "$BUILDER_SRC" ]; then
			echo "+ Binary $BIN will be installed from $BUILDER_SRC"
		else
			echo "⚠ Binary $BIN does not exist and $BUILDER_SRC not found"
		fi

		coredns_unit_src="$DIR/systemd/coredns.service"
		[ ! -f "$coredns_unit_src" ] && coredns_unit_src="$DIR/../contrib/systemd/coredns.service"
		if [ -f "$coredns_unit_src" ]; then
			diff_file "$UNITS/coredns.service" "$coredns_unit_src" "CoreDNS service"
		fi
		diff_file "$UNITS/noads-builder.service" "$DIR/systemd/noads-builder.service" "Systemd service"
		diff_file "$UNITS/noads-builder.timer" "$DIR/systemd/noads-builder.timer" "Systemd timer"
		diff_file "$UNITS/noads-builder.path" "$DIR/systemd/noads-builder.path" "Systemd path unit"
		if [ -f "$COREFILE" ]; then
			echo "✓ Configuration file $COREFILE exists"
		else
			echo "+ Configuration file $COREFILE will be created"
		fi
		if [ -f "$HOSTS_FILE" ]; then
			echo "✓ Custom records file $HOSTS_FILE exists"
		else
			echo "+ Custom records file $HOSTS_FILE will be created"
		fi
		if [ -f "$PW_FILE" ]; then
			echo "✓ Web UI password file $PW_FILE exists"
		else
			echo "+ Web UI password file $PW_FILE will be generated"
		fi
	fi
	exit 0
fi

# Root check for installation or uninstallation
if [ "$(id -u)" -ne 0 ]; then
	echo "Error: this operation requires root privileges. Please run with sudo." >&2
	exit 1
fi

if [ "$IS_UNINSTALL" -eq 1 ]; then
	echo "Uninstalling noads..."
	if command -v systemctl >/dev/null 2>&1; then
		systemctl stop coredns.service noads-builder.service noads-builder.timer noads-builder.path noads-container.service 2>/dev/null || true
		systemctl disable coredns.service noads-builder.timer noads-builder.path noads-container.service 2>/dev/null || true
	fi
	for unit in coredns.service noads-builder.service noads-builder.timer noads-builder.path noads-container.service; do
		if [ -f "$UNITS/$unit" ]; then
			rm -f "$UNITS/$unit"
			echo "✓ Removed $UNITS/$unit"
		fi
	done
	if command -v systemctl >/dev/null 2>&1; then
		systemctl daemon-reload
	fi
	for bin_path in "$COREDNS_BIN" "$BIN"; do
		if [ -f "$bin_path" ]; then
			rm -f "$bin_path"
			echo "✓ Removed $bin_path"
		fi
	done
	echo ""
	echo "Uninstall complete."
	echo "Configuration and data directories were kept intact:"
	[ -d /etc/coredns ] && echo "  - /etc/coredns"
	[ -d "$STATE" ] && echo "  - $STATE"
	echo "Remove them manually if you no longer need your lists or settings."
	exit 0
fi

print_status
check_port53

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

	# 1. State directory and Web UI password
	install -d -m 0755 "$STATE" "$STATE/lists"
	echo "✓ Ensured state directory $STATE and $STATE/lists exist"
	generate_password_if_needed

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
	elif [ -f "$PW_FILE" ]; then
		echo "✓ Web UI password loaded from $PW_FILE"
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

# 1. Binaries
install -d -m 0755 /usr/local/bin

if [ -f "$COREDNS_SRC" ]; then
	install -m 0755 "$COREDNS_SRC" "$COREDNS_BIN"
	echo "✓ Installed $COREDNS_BIN"
elif [ -x "$COREDNS_BIN" ]; then
	echo "✓ Using existing $COREDNS_BIN ($("$COREDNS_BIN" -version 2>/dev/null || echo 'unknown'))"
else
	echo "⚠  CoreDNS binary not found at $COREDNS_SRC or $COREDNS_BIN"
	echo "   Run 'make coredns' to build it."
fi

if [ -f "$BUILDER_SRC" ]; then
	install -m 0755 "$BUILDER_SRC" "$BIN"
	echo "✓ Installed $BIN"
elif [ -x "$BIN" ]; then
	echo "✓ Using existing $BIN"
else
	echo "Error: noads-builder binary not found at $BUILDER_SRC" >&2
	echo "Build it first with 'make builder' or 'make dist' before installing." >&2
	exit 1
fi

# 2. System user and Configuration files
if ! id coredns >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1; then
		useradd -r -s /usr/sbin/nologin -d "$STATE" -c "CoreDNS DNS server" coredns 2>/dev/null || true
	elif command -v adduser >/dev/null 2>&1; then
		adduser -S -D -H -h "$STATE" -s /sbin/nologin coredns 2>/dev/null || true
	fi
fi

install -d -m 0755 /etc/coredns
if [ ! -f "$COREFILE" ]; then
	cf_src="$DIR/Corefile.example"
	[ ! -f "$cf_src" ] && cf_src="$DIR/../contrib/Corefile.example"
	[ ! -f "$cf_src" ] && cf_src="$DIR/contrib/Corefile.example"
	if [ -f "$cf_src" ]; then
		install -m 0644 "$cf_src" "$COREFILE"
		echo "✓ Installed default $COREFILE"
	fi
else
	echo "✓ Kept existing $COREFILE"
fi

if [ ! -f "$HOSTS_FILE" ]; then
	hf_src="$DIR/hosts.example"
	[ ! -f "$hf_src" ] && hf_src="$DIR/hosts"
	[ ! -f "$hf_src" ] && hf_src="$DIR/../contrib/docker/hosts"
	[ ! -f "$hf_src" ] && hf_src="$DIR/contrib/docker/hosts"
	if [ -f "$hf_src" ]; then
		install -m 0644 "$hf_src" "$HOSTS_FILE"
		echo "✓ Installed default $HOSTS_FILE"
	fi
fi

# 3. State directory and Web UI password
if id coredns >/dev/null 2>&1; then
	install -d -m 0755 -o coredns -g coredns "$STATE" "$STATE/lists"
	# The container runs as its own user (uid 10053); hand its files back.
	chown -R coredns:coredns "$STATE"
else
	install -d -m 0755 "$STATE" "$STATE/lists"
	echo "⚠  User coredns does not exist; create it and chown $STATE to it"
fi
echo "✓ Created $STATE and $STATE/lists"
generate_password_if_needed
rm -f "$STATE/README.md"

if [ ! -e "$STATE/rebuild.request" ]; then
	if id coredns >/dev/null 2>&1; then
		install -m 0644 -o coredns -g coredns /dev/null "$STATE/rebuild.request"
	else
		install -m 0644 /dev/null "$STATE/rebuild.request"
	fi
	echo "✓ Created $STATE/rebuild.request"
fi

# 4. Units
install -d -m 0755 "$UNITS"
coredns_unit_src="$DIR/systemd/coredns.service"
[ ! -f "$coredns_unit_src" ] && coredns_unit_src="$DIR/../contrib/systemd/coredns.service"
if [ -f "$coredns_unit_src" ]; then
	install -m 0644 "$coredns_unit_src" "$UNITS/coredns.service"
	echo "✓ Installed $UNITS/coredns.service"
fi
install -m 0644 "$DIR/systemd/noads-builder.service" "$UNITS/noads-builder.service"
install -m 0644 "$DIR/systemd/noads-builder.timer" "$UNITS/noads-builder.timer"
install -m 0644 "$DIR/systemd/noads-builder.path" "$UNITS/noads-builder.path"
echo "✓ Installed $UNITS/noads-builder.service, .timer and .path"

# 5. Reload and start units
if command -v systemctl >/dev/null 2>&1; then
	systemctl daemon-reload
	if [ -f "$UNITS/coredns.service" ] || systemctl list-unit-files coredns.service 2>/dev/null | grep -q "coredns.service"; then
		systemctl enable coredns.service 2>/dev/null || true
		echo "✓ Enabled coredns.service"
		echo "ℹ  Did not restart coredns.service. To do so when ready, run:"
		echo "   systemctl restart coredns.service"
	fi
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
fi

# 5. Password configuration check
if [ -f "$PW_FILE" ]; then
	echo "✓ Web UI password loaded from $PW_FILE"
fi

echo ""
echo "Done."
echo "ℹ  Tip: You can switch to a container setup anytime with: ./install.sh --container"
