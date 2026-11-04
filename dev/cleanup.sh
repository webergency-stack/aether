#!/bin/bash
set -e
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Load .env file
if [ ! -f .env ]; then
    echo "Error: .env file not found."
    exit 1
fi

export $(grep -v '^#' .env | sed 's/\r$//' | xargs)

if [ -z "$ssh" ] || [ -z "$pass" ]; then
    echo "Error: ssh or pass variables are missing in .env."
    exit 1
fi

SSH_USER=$(echo "$ssh" | cut -d'@' -f1)
SSH_HOST=$(echo "$ssh" | cut -d'@' -f2)

expect -c "
    set timeout 120
    spawn ssh -o StrictHostKeyChecking=no $SSH_USER@$SSH_HOST \"
        echo '=== STOPPING AETHER CONTAINERS ===' &&
        podman ps -a --filter name=aether- -q | xargs -r podman stop -t 2 || true
        podman ps -a --filter name=aether- -q | xargs -r podman rm -f || true

        echo '=== KILLING SANDBOXES ===' &&
        pkill -9 -x aether-sandbox || true
        pkill -9 aether-sandbox || true

        echo '=== DELETING VETH INTERFACES ===' &&
        ip link show | grep -E -o 'veth_h[0-9]*_\\\\w+|veth_s[0-9]*_\\\\w+|veth_h_\\\\w+|veth_s_\\\\w+' | sort -u | while read link; do
            ip link delete \\\$link || true
        done

        echo '=== DELETING NETNS ===' &&
        ip netns list | cut -d' ' -f1 | grep -E '^aether_ns_' | while read ns; do
            ip netns delete \\\$ns || true
        done

        echo '=== CLEANING NFTABLES TABLES ===' &&
        nft list tables inet 2>/dev/null | grep -E -o 'aether_pod_[a-zA-Z0-9_-]+' | sort -u | while read table; do
            nft delete table inet \\\$table || true
        done

        echo '=== RESTARTING AETHER DAEMON ===' &&
        systemctl restart aether-daemon &&
        systemctl status aether-daemon
    \"
    expect {
        \"*password:\" {
            send \"$pass\r\"
            exp_continue
        }
        eof
    }
"
