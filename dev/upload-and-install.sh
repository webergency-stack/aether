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

# Ensure aether-installer.sh exists
if [ ! -f aether-installer.sh ]; then
    echo "Error: aether-installer.sh not found."
    exit 1
fi

deploy_to_server() {
    local target_ssh="$1"
    local target_pass="$2"

    local SSH_USER=$(echo "$target_ssh" | cut -d'@' -f1)
    local SSH_HOST=$(echo "$target_ssh" | cut -d'@' -f2)

    echo "--> Uploading aether-installer.sh to $SSH_HOST..."
    expect -c "
        set timeout 120
        spawn scp -o StrictHostKeyChecking=no aether-installer.sh $SSH_USER@$SSH_HOST:/root/
        expect {
            \"*password:\" {
                send \"$target_pass\r\"
                exp_continue
            }
            \"*yes/no*\" {
                send \"yes\r\"
                exp_continue
            }
            eof
        }
    "

    echo "--> Executing installer on $SSH_HOST..."
    expect -c "
        set timeout 600
        spawn ssh -o StrictHostKeyChecking=no $SSH_USER@$SSH_HOST \"bash /root/aether-installer.sh\"
        expect {
            \"*password:\" {
                send \"$target_pass\r\"
                exp_continue
            }
            \"*yes/no*\" {
                send \"yes\r\"
                exp_continue
            }
            eof
        }
    "

    echo "--> Cleaning up remote installer file on $SSH_HOST..."
    expect -c "
        set timeout 30
        spawn ssh -o StrictHostKeyChecking=no $SSH_USER@$SSH_HOST \"rm -f /root/aether-installer.sh\"
        expect {
            \"*password:\" {
                send \"$target_pass\r\"
                exp_continue
            }
            eof
        }
    "
}

SERVER_FILTER=""
if [ "$1" = "--server" ] && [ -n "$2" ]; then
    SERVER_FILTER="$2"
fi

if [ -z "$SERVER_FILTER" ] || [ "$SERVER_FILTER" = "1" ]; then
    deploy_to_server "$ssh" "$pass"
fi

if [ -n "$ssh2" ] && [ -n "$pass2" ] && ( [ -z "$SERVER_FILTER" ] || [ "$SERVER_FILTER" = "2" ] ); then
    deploy_to_server "$ssh2" "$pass2"
fi

echo "Deployment and installation successfully completed!"
