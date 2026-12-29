#!/bin/bash
set -e
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Parse flags
if [ "$1" = "--bump" ] || [ "$1" = "--patch" ]; then
    ./dev/bump-version.sh
fi

CARGO_TOML="crates/aether-common/Cargo.toml"
VERSION=$(grep '^version = ' "$CARGO_TOML" | head -1 | cut -d '"' -f 2)

# Checks (expects static musl binaries from ./dev/build-binaries.sh --arch amd64|arm64)
# amd64 -> x86_64-unknown-linux-musl, arm64 -> aarch64-unknown-linux-musl
BINARIES=("aether-daemon" "aether-sandbox" "aether-cli" "aether-bundler" "aether-ingress")
for bin in "${BINARIES[@]}"; do
    if [ ! -f "release/$bin" ]; then
        echo "Error: Binary release/$bin not found. Run ./dev/build-binaries.sh --arch amd64 (x86_64-unknown-linux-musl) or --arch arm64 (aarch64-unknown-linux-musl) first."
        exit 1
    fi
done

echo "Packaging Aether v$VERSION binaries..."
TEMP_TAR=$(mktemp)
tar -czf "$TEMP_TAR" -C release aether-daemon aether-sandbox aether-cli aether-bundler aether-ingress

echo "Generating aether-installer.sh..."
cat << 'EOF' > aether-installer.sh
#!/bin/bash
set -e

# Self-Extracting Aether Installer
# This script installs system dependencies, configuration paths, Aether systemd services, and registers commands.

if [ "$EUID" -ne 0 ]; then
    echo "Error: Please run as root (sudo)."
    exit 1
fi

echo "=== Aether System Installer ==="

# 1. Detect Package Manager and Install Dependencies
echo "--> Checking system dependencies..."
if command -v apt-get &> /dev/null; then
    apt-get update -y
    apt-get install -y podman nftables iproute2 nginx certbot python3-certbot-nginx logrotate tar gzip
elif command -v yum &> /dev/null || command -v dnf &> /dev/null; then
    PKG_MAN=$(command -v dnf || command -v yum)
    $PKG_MAN install -y podman nftables iproute-tc nginx certbot python3-certbot-nginx logrotate tar gzip
else
    echo "Warning: Could not detect apt, yum, or dnf. Please ensure podman, nftables, iproute2, nginx, tar, and gzip are installed manually."
fi

# Ensure nginx is enabled and running
if command -v systemctl &> /dev/null; then
    systemctl enable nginx 2>/dev/null || true
    systemctl start nginx 2>/dev/null || true
fi

# 2. Extract Payload
echo "--> Extracting Aether binaries..."
TEMP_DIR=$(mktemp -d -t aether-install.XXXXXX)
PAYLOAD_LINE=$(awk '/^__PAYLOAD_BELOW__/ {print NR + 1; exit 0;}' "$0")
tail -n +$PAYLOAD_LINE "$0" | tar -xz -C "$TEMP_DIR"

# 3. Clean Up Old Binaries from system PATH
echo "--> Cleaning up old paths..."
rm -f /usr/local/bin/aether-daemon
rm -f /usr/local/bin/aether-sandbox
rm -f /usr/local/bin/aether-cli
rm -f /usr/local/bin/aether-bundler
rm -f /usr/local/bin/aether-ingress
rm -f /usr/local/bin/aether

# 4. Deploy Binaries to Private Directory
echo "--> Installing binaries to private directory /usr/local/lib/aether/..."
mkdir -p /usr/local/lib/aether
install -m 0755 "$TEMP_DIR/aether-daemon" /usr/local/lib/aether/aether-daemon
install -m 0755 "$TEMP_DIR/aether-sandbox" /usr/local/lib/aether/aether-sandbox
install -m 0755 "$TEMP_DIR/aether-cli" /usr/local/lib/aether/aether-cli
install -m 0755 "$TEMP_DIR/aether-bundler" /usr/local/lib/aether/aether-bundler
install -m 0755 "$TEMP_DIR/aether-ingress" /usr/local/lib/aether/aether-ingress

# Symlink ONLY the standard 'aether' command to global PATH
ln -sf /usr/local/lib/aether/aether-cli /usr/local/bin/aether

# 5. Create Directories and Encryption Master Key
echo "--> Setting up folders and configuration templates..."
mkdir -p /etc/aether
chmod 700 /etc/aether
mkdir -p /var/lib/aether/instances /var/lib/aether/backups
mkdir -p /var/log/aether

MASTER_KEY="/etc/aether/master.key"
if [ ! -f "$MASTER_KEY" ]; then
    echo "--> Initializing 256-bit host master encryption key..."
    (
        umask 077
        head -c 32 /dev/urandom > "$MASTER_KEY"
    )
    chmod 600 "$MASTER_KEY"
fi

# Generate auth token if not exists
AUTH_TOKEN_FILE="/etc/aether/auth.token"
if [ ! -f "$AUTH_TOKEN_FILE" ]; then
    echo "--> Generating secure API bearer token..."
    (
        umask 077
        head -c 32 /dev/urandom | od -A n -v -t x1 | tr -d ' \n' > "$AUTH_TOKEN_FILE"
    )
    chmod 600 "$AUTH_TOKEN_FILE"
    echo "Generated API bearer token at $AUTH_TOKEN_FILE"
fi

# Write default config if not exists
CONFIG_FILE="/etc/aether/aether.yml"
if [ ! -f "$CONFIG_FILE" ]; then
    (
        umask 077
        cat << 'INNER_EOF' > "$CONFIG_FILE"
# Aether Daemon Configuration (snake_case YAML; TLS terminates at Nginx/Certbot)
api_bind: "127.0.0.1:8585"
instances_path: "/var/lib/aether/instances"
vpn_interface: "wg0"
runtime: "podman"
cpu_limit: 1.0
memory_limit: "512m"
INNER_EOF
    )
    chmod 600 "$CONFIG_FILE"
    echo "Created default config at $CONFIG_FILE"
else
    echo "Configuration file already exists at $CONFIG_FILE, skipping..."
fi

# 6. Setup Systemd Service pointing to private path
echo "--> Registering systemd service..."
if [ -f /etc/systemd/system/aether.service ] && [ ! -L /etc/systemd/system/aether.service ]; then
    systemctl disable aether.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/aether.service
fi
SERVICE_FILE="/etc/systemd/system/aether-daemon.service"
cat << 'INNER_EOF' > "$SERVICE_FILE"
[Unit]
Description=Aether Container and Pod Isolation Orchestrator Daemon
Documentation=https://github.com/webergency-stack/aether
After=network.target network-online.target nginx.service
Wants=network-online.target nginx.service

[Service]
Type=simple
ExecStart=/usr/local/lib/aether/aether-daemon
Restart=always
RestartSec=2
KillMode=process
TimeoutStopSec=30
LimitNOFILE=65536
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
StateDirectory=aether
LogsDirectory=aether
ConfigurationDirectory=aether
ConfigurationDirectoryMode=0700
# -/usr/local/bin enables daemon-side gVisor (runsc) auto-install under ProtectSystem=full.
# Note: OS package-manager installation for krun writes to /usr and /var/lib/dpkg; run `sudo aether runtime install krun` on the host if needed.
ReadWritePaths=-/etc/nginx -/etc/letsencrypt -/etc/logrotate.d -/run/netns -/var/lib/aether -/var/log/aether -/etc/containers -/usr/local/bin
EnvironmentFile=-/etc/aether/aether.env
StandardOutput=journal
StandardError=journal
SyslogIdentifier=aether-daemon

[Install]
WantedBy=multi-user.target
Alias=aether.service
INNER_EOF
chmod 644 "$SERVICE_FILE"

INGRESS_SERVICE_FILE="/etc/systemd/system/aether-ingress.service"
cat << 'INNER_EOF' > "$INGRESS_SERVICE_FILE"
[Unit]
Description=Aether Built-in Reverse Proxy, TLS Terminator, and ACME Ingress
Documentation=https://github.com/webergency-stack/aether
# Intentionally separate from aether-daemon.service (no PartOf/BindsTo) so daemon
# restarts never drop live TLS, HTTP, or WebSocket connections.
After=network.target network-online.target aether-daemon.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/lib/aether/aether-ingress
Restart=on-failure
RestartSec=3
TimeoutStopSec=30
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
# Prefix '-' ignores missing paths on first start before certs/logs are created.
ReadWritePaths=-/var/lib/aether -/var/log/aether
EnvironmentFile=-/etc/aether/aether.env
StandardOutput=journal
StandardError=journal
SyslogIdentifier=aether-ingress

[Install]
WantedBy=multi-user.target
INNER_EOF
chmod 644 "$INGRESS_SERVICE_FILE"

# Create canonical logrotate configuration for daemon and instance logs
cat << 'INNER_EOF' > /etc/logrotate.d/aether
/var/lib/aether/instances/*/*.log /var/log/aether/*.log /var/log/aether.log {
    su root root
    daily
    missingok
    rotate 7
    maxsize 50M
    compress
    delaycompress
    notifempty
    copytruncate
}
INNER_EOF
chmod 644 /etc/logrotate.d/aether

# Enable IPv4 forwarding so allowlisted sandbox egress routes cleanly through host NAT/nftables
echo "--> Enabling net.ipv4.ip_forward..."
install -d -m 0755 /etc/sysctl.d
printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/99-aether.conf
chmod 0644 /etc/sysctl.d/99-aether.conf
if command -v sysctl >/dev/null 2>&1; then
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
fi

# Reload and enable
systemctl daemon-reload
systemctl enable aether-daemon.service
systemctl restart aether-daemon.service

# Wait briefly for daemon HTTP readiness
echo "--> Waiting for Aether daemon HTTP readiness..."
API_BIND=$(awk '/^[[:space:]]*api_bind:/ {sub(/^[[:space:]]*api_bind:[[:space:]]*/, ""); sub(/[[:space:]]+#.*$/, ""); gsub(/["'\''[:space:]]/, ""); print; exit}' "$CONFIG_FILE" 2>/dev/null || true)
API_BIND="${API_BIND:-127.0.0.1:8585}"
API_HOST="${API_BIND%:*}"
API_PORT="${API_BIND##*:}"
API_HOST="${API_HOST#[}"
API_HOST="${API_HOST%]}"
case "$API_PORT" in
    ''|*[!0-9]*) API_PORT=8585 ;;
esac
if [ "$API_HOST" = "0.0.0.0" ] || [ "$API_HOST" = "::" ] || [ -z "$API_HOST" ]; then
    API_HOST="127.0.0.1"
fi
READY=0
for _ in $(seq 1 30); do
    if command -v python3 >/dev/null 2>&1; then
        if python3 - "$API_HOST" "$API_PORT" >/dev/null 2>&1 <<'PY_EOF'
import http.client
import sys

host, port = sys.argv[1], int(sys.argv[2])
conn = http.client.HTTPConnection(host, port, timeout=1)
try:
    conn.request("GET", "/api/health")
    resp = conn.getresponse()
    sys.exit(0 if 200 <= resp.status < 500 else 1)
finally:
    conn.close()
PY_EOF
        then
            READY=1
            break
        fi
    elif (echo >/dev/tcp/"$API_HOST"/"$API_PORT") >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 0.5
done
if [ "$READY" -eq 1 ]; then
    echo "Aether daemon is ready on ${API_HOST}:${API_PORT}."
else
    echo "Warning: Aether daemon did not respond on ${API_HOST}:${API_PORT} within 15s (check: journalctl -u aether-daemon -n 50)."
fi

# Clean up
rm -rf "$TEMP_DIR"

echo "=== Aether Installation Completed Successfully! ==="
echo "Only the 'aether' command is registered globally."
echo "Note: aether-ingress.service is installed at /etc/systemd/system/aether-ingress.service (NOT enabled automatically)."
echo "      To switch from nginx to built-in aether-ingress on ports 80/443, configure 'ingress:' in /etc/aether/aether.yml and run:"
echo "        systemctl disable --now nginx && systemctl enable --now aether-ingress.service"
exit 0
__PAYLOAD_BELOW__
EOF

sed -i.bak "s/=== Aether System Installer ===/=== Aether System Installer (v$VERSION) ===/" aether-installer.sh && rm -f aether-installer.sh.bak

cat "$TEMP_TAR" >> aether-installer.sh
rm "$TEMP_TAR"

chmod +x aether-installer.sh
echo "Success! Generated self-extracting installer bundle (v$VERSION): ./aether-installer.sh"
