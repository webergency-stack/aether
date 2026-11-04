#!/bin/bash
set -e
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Parse flags
if [ "$1" = "--bump" ] || [ "$1" = "--patch" ]; then
    ./dev/bump-version.sh
fi

VERSION=$(grep '^version = ' aether-common/Cargo.toml | head -1 | cut -d '"' -f 2)

# Checks
BINARIES=("aether-daemon" "aether-sandbox" "aether-cli" "aether-bundler")
for bin in "${BINARIES[@]}"; do
    if [ ! -f "release/$bin" ]; then
        echo "Error: Binary release/$bin not found. Please run ./dev/build-binaries.sh --arch amd64 first."
        exit 1
    fi
done

echo "Packaging Aether v$VERSION binaries..."
TEMP_TAR=$(mktemp)
tar -czf "$TEMP_TAR" -C release aether-daemon aether-sandbox aether-cli aether-bundler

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
    apt-get install -y podman nftables iproute2 tar gzip nginx certbot python3-certbot-nginx openssl logrotate
elif command -v yum &> /dev/null || command -v dnf &> /dev/null; then
    PKG_MAN=$(command -v dnf || command -v yum)
    $PKG_MAN install -y podman nftables iproute-tc tar gzip nginx certbot python3-certbot-nginx openssl logrotate
else
    echo "Warning: Could not detect apt, yum, or dnf. Please ensure podman, nftables, iproute2, and nginx are installed manually."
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
rm -f /usr/local/bin/aether

# 4. Deploy Binaries to Private Directory
echo "--> Installing binaries to private directory /usr/local/lib/aether/..."
mkdir -p /usr/local/lib/aether
mv "$TEMP_DIR/aether-daemon" /usr/local/lib/aether/
mv "$TEMP_DIR/aether-sandbox" /usr/local/lib/aether/
mv "$TEMP_DIR/aether-cli" /usr/local/lib/aether/
mv "$TEMP_DIR/aether-bundler" /usr/local/lib/aether/

chmod +x /usr/local/lib/aether/aether-daemon
chmod +x /usr/local/lib/aether/aether-sandbox
chmod +x /usr/local/lib/aether/aether-cli
chmod +x /usr/local/lib/aether/aether-bundler

# Symlink ONLY the standard 'aether' command to global PATH
ln -sf /usr/local/lib/aether/aether-cli /usr/local/bin/aether

# 5. Create Directories and Encryption Master Key
echo "--> Setting up folders and configuration templates..."
mkdir -p /etc/aether
chmod 700 /etc/aether
mkdir -p /var/lib/aether/instances
mkdir -p /var/log/aether

MASTER_KEY="/etc/aether/master.key"
if [ ! -f "$MASTER_KEY" ]; then
    echo "--> Initializing 256-bit host master encryption key..."
    if command -v openssl &> /dev/null; then
        openssl rand 32 > "$MASTER_KEY"
    else
        head -c 32 /dev/urandom > "$MASTER_KEY"
    fi
    chmod 600 "$MASTER_KEY"
fi

# Generate auth token if not exists
AUTH_TOKEN_FILE="/etc/aether/auth.token"
if [ ! -f "$AUTH_TOKEN_FILE" ]; then
    echo "--> Generating secure API bearer token..."
    if command -v openssl &> /dev/null; then
        openssl rand -hex 32 > "$AUTH_TOKEN_FILE"
    else
        head -c 32 /dev/urandom | od -A n -v -t x1 | tr -d ' \n' > "$AUTH_TOKEN_FILE"
    fi
    chmod 600 "$AUTH_TOKEN_FILE"
    echo "Generated API bearer token at $AUTH_TOKEN_FILE"
fi

# Write default config if not exists
CONFIG_FILE="/etc/aether/aether.yml"
if [ ! -f "$CONFIG_FILE" ]; then
    cat << 'INNER_EOF' > "$CONFIG_FILE"
# Aether Daemon Configuration
api_bind: "127.0.0.1:8585"
instances_path: "/var/lib/aether/instances"
vpn_interface: "wg0"
runtime: "podman"
cpu_limit: 1.0
memory_limit: "512m"
INNER_EOF
    echo "Created default config at $CONFIG_FILE"
else
    echo "Configuration file already exists at $CONFIG_FILE, skipping..."
fi

# 6. Setup Systemd Service pointing to private path
echo "--> Registering systemd service..."
SERVICE_FILE="/etc/systemd/system/aether-daemon.service"
cat << 'INNER_EOF' > "$SERVICE_FILE"
[Unit]
Description=Aether Container Orchestrator Daemon
After=network.target nginx.service
Wants=nginx.service

[Service]
Type=simple
ExecStart=/usr/local/lib/aether/aether-daemon
Restart=always
RestartSec=5
LimitNOFILE=65536
KillMode=mixed

[Install]
WantedBy=multi-user.target
INNER_EOF

# Create logrotate configuration for instance logs
cat << 'INNER_EOF' > /etc/logrotate.d/aether
/var/lib/aether/instances/*/*.log {
    su root root
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
INNER_EOF

# Reload and enable
systemctl daemon-reload
systemctl enable aether-daemon
systemctl restart aether-daemon

# Clean up
rm -rf "$TEMP_DIR"

echo "=== Aether Installation Completed Successfully! ==="
echo "Only the 'aether' command is registered globally."
exit 0
__PAYLOAD_BELOW__
EOF

sed -i.bak "s/=== Aether System Installer ===/=== Aether System Installer (v$VERSION) ===/" aether-installer.sh && rm -f aether-installer.sh.bak

cat "$TEMP_TAR" >> aether-installer.sh
rm "$TEMP_TAR"

chmod +x aether-installer.sh
echo "Success! Generated self-extracting installer bundle (v$VERSION): ./aether-installer.sh"
