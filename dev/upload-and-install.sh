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

# Ensure aether-installer.sh exists
if [ ! -f aether-installer.sh ]; then
    echo "Error: aether-installer.sh not found."
    exit 1
fi

run_ssh() {
    local target="$1"
    local password="$2"
    local timeout_s="$3"
    local cmd="$4"

    if [ -n "$password" ]; then
        SSH_TARGET="$target" SSH_PASS="$password" SSH_TIMEOUT="$timeout_s" SSH_CMD="$cmd" \
            expect -c '
                set timeout $env(SSH_TIMEOUT)
                set target $env(SSH_TARGET)
                set password $env(SSH_PASS)
                set cmd $env(SSH_CMD)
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
        ssh -o StrictHostKeyChecking=accept-new -- "$target" "$cmd"
    fi
}

run_scp() {
    local target="$1"
    local password="$2"
    local timeout_s="$3"
    local dest="$4"
    shift 4

    if [ -n "$password" ]; then
        SSH_PASS="$password" SSH_TIMEOUT="$timeout_s" SCP_DEST="$dest" \
            expect -c '
                set timeout $env(SSH_TIMEOUT)
                set password $env(SSH_PASS)
                set dest $env(SCP_DEST)
                spawn scp -o StrictHostKeyChecking=accept-new -- {*}$argv $dest
                expect {
                    "*password:" {
                        send -- "$password\r"
                        exp_continue
                    }
                    eof
                }
                catch wait result
                exit [lindex $result 3]
            ' -- "$@"
    else
        scp -o StrictHostKeyChecking=accept-new -- "$@" "$dest"
    fi
}

deploy_to_server() {
    local target_ssh="$1"
    local target_pass="$2"
    local ssh_host="${target_ssh#*@}"

    echo "--> Uploading aether-installer.sh to $ssh_host..."
    run_scp "$target_ssh" "$target_pass" 120 "$target_ssh:/root/" aether-installer.sh

    echo "--> Executing installer on $ssh_host..."
    run_ssh "$target_ssh" "$target_pass" 600 "bash /root/aether-installer.sh"

    echo "--> Cleaning up remote installer file on $ssh_host..."
    run_ssh "$target_ssh" "$target_pass" 30 "rm -f /root/aether-installer.sh"
}

SERVER_FILTER=""
if [ "${1:-}" = "--server" ] && [ -n "${2:-}" ]; then
    SERVER_FILTER="$2"
fi

if [ -z "$SERVER_FILTER" ] || [ "$SERVER_FILTER" = "1" ]; then
    deploy_to_server "$ssh" "${pass:-}"
fi

if [ -n "${ssh2:-}" ] && { [ -z "$SERVER_FILTER" ] || [ "$SERVER_FILTER" = "2" ]; }; then
    deploy_to_server "$ssh2" "${pass2:-}"
fi

echo "Deployment and installation successfully completed!"
