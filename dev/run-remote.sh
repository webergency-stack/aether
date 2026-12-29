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

if [ ! -f .env ]; then
    echo "Error: .env file not found."
    exit 1
fi
load_dotenv .env

if [ "${1:-}" = "--server" ] && [ "${2:-}" = "2" ]; then
    shift 2
    target_ssh="${ssh2:-}"
    target_pass="${pass2:-}"
else
    target_ssh="${ssh:-}"
    target_pass="${pass:-}"
fi

if [ -z "$target_ssh" ]; then
    echo "Error: ssh variable is missing in .env."
    exit 1
fi

CMD="$*"
if [ -z "$CMD" ]; then
    CMD="uptime"
fi

if [ -n "$target_pass" ]; then
    export SSH_TARGET="$target_ssh" SSH_PASS="$target_pass" CMD
    expect -c '
        set timeout 60
        log_user 1
        set target $env(SSH_TARGET)
        set password $env(SSH_PASS)
        set cmd $env(CMD)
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
    ssh -o StrictHostKeyChecking=accept-new -- "$target_ssh" "$CMD"
fi
