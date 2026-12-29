#!/bin/bash
set -euo pipefail

if [ -z "${AETHER_SSH_HOST:-}" ]; then
    echo "Error: AETHER_SSH_HOST is required (e.g. AETHER_SSH_HOST=host.example.com ./dev/test-update.sh)" >&2
    exit 1
fi

SSH_USER="${AETHER_SSH_USER:-root}"

# Uses standard SSH key authentication; pass optional remote command args to run.
exec ssh -o StrictHostKeyChecking=accept-new "${SSH_USER}@${AETHER_SSH_HOST}" "$@"
