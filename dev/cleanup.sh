#!/bin/bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

load_dotenv() {
    local env_file="$1"
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        case "$line" in
            ''|\#*) continue ;;
        esac
        if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
            local key="${BASH_REMATCH[1]}"
            local val="${BASH_REMATCH[2]}"
            if [[ "$val" =~ ^\"(.*)\"$ ]]; then
                val="${BASH_REMATCH[1]}"
            elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
                val="${BASH_REMATCH[1]}"
            fi
            export "$key=$val"
        fi
    done < "$env_file"
}

# Load .env file safely without word splitting
if [ ! -f .env ]; then
    echo "Error: .env file not found."
    exit 1
fi
load_dotenv .env

if [ -z "${ssh:-}" ]; then
    echo "Error: ssh variable is missing in .env."
    exit 1
fi

SSH_TARGET="$ssh"
REMOTE_CMD="$(cat <<'EOF'
set -e
echo '=== STOPPING AETHER CONTAINERS ==='
podman ps -a --filter name=aether- -q | xargs -r podman stop -t 2 || true
podman ps -a --filter name=aether- -q | xargs -r podman rm -f || true
podman ps -a --filter name=aether-task- -q | xargs -r podman stop -t 2 || true
podman ps -a --filter name=aether-task- -q | xargs -r podman rm -f || true

echo '=== KILLING SANDBOXES ==='
pkill -9 -x aether-sandbox || true
pkill -9 aether-sandbox || true

echo '=== DELETING VETH INTERFACES ==='
ip link show | grep -E -o 'veth_h[0-9]*_[A-Za-z0-9_-]+|veth_s[0-9]*_[A-Za-z0-9_-]+|veth_h_[A-Za-z0-9_-]+|veth_s_[A-Za-z0-9_-]+' | sort -u | while read -r link; do
    ip link delete "$link" || true
done

echo '=== DELETING NETNS ==='
ip netns list | cut -d' ' -f1 | grep -E '^aether_ns_' | while read -r ns; do
    ip netns delete "$ns" || true
done

echo '=== CLEANING NFTABLES TABLES ==='
nft list tables inet 2>/dev/null | grep -E -o 'aether_pod_[a-zA-Z0-9_-]+' | sort -u | while read -r table; do
    nft delete table inet "$table" || true
done

echo '=== RESTARTING AETHER DAEMON ==='
systemctl restart aether-daemon
systemctl status aether-daemon --no-pager
EOF
)"

if [ -n "${pass:-}" ]; then
    export SSH_TARGET SSH_PASS="$pass" REMOTE_CMD
    expect -c '
        set timeout 120
        set target $env(SSH_TARGET)
        set password $env(SSH_PASS)
        set cmd $env(REMOTE_CMD)
        spawn ssh -o StrictHostKeyChecking=accept-new -- $target $cmd
        expect {
            "*password:" {
                send -- "$password\r"
                exp_continue
            }
            eof
        }
        catch wait result
        exit [lindex $result 3]
    '
else
    ssh -o StrictHostKeyChecking=accept-new -- "$SSH_TARGET" "$REMOTE_CMD"
fi
