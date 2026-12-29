#!/bin/bash
set -euo pipefail

if [ -z "${AETHER_SSH_HOST:-}" ]; then
    echo "Error: AETHER_SSH_HOST is required (e.g. AETHER_SSH_HOST=host.example.com ./dev/restart-daemon.sh)" >&2
    exit 1
fi

SSH_USER="${AETHER_SSH_USER:-root}"

exec ssh -o StrictHostKeyChecking=accept-new "${SSH_USER}@${AETHER_SSH_HOST}" \
    "systemctl stop aether-daemon && cp /root/aether-daemon /root/aether-sandbox /root/aether-cli /root/aether-bundler /usr/local/lib/aether/ && chmod +x /usr/local/lib/aether/aether-* && systemctl start aether-daemon && systemctl status aether-daemon"
