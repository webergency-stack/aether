#!/bin/bash
set -e
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Load .env file
if [ ! -f .env ]; then
    echo "Error: .env file not found."
    exit 1
fi

# Load variables, stripping any Windows carriage returns (\r)
export $(grep -v '^#' .env | sed 's/\r$//' | xargs)

if [ -z "$ssh" ]; then
    echo "Error: Could not find 'ssh' in .env file."
    echo "Please ensure .env contains:"
    echo "ssh=user@host"
    exit 1
fi

# Ensure release binaries exist
if [ ! -d release ]; then
    echo "Error: release directory does not exist. Run dev/build-binaries.sh first."
    exit 1
fi

# Check for binaries
BINARIES=("aether-daemon" "aether-sandbox" "aether-cli" "aether-bundler")
for bin in "${BINARIES[@]}"; do
    if [ ! -f "release/$bin" ]; then
        echo "Error: Binary release/$bin not found. Run dev/build-binaries.sh first."
        exit 1
    fi
done

upload_to_server() {
    local target_ssh="$1"
    local target_pass="$2"

    local SSH_USER=$(echo "$target_ssh" | cut -d'@' -f1)
    local SSH_HOST=$(echo "$target_ssh" | cut -d'@' -f2)

    if [ -z "$SSH_USER" ] || [ -z "$SSH_HOST" ]; then
        echo "Error: Invalid ssh connection format '$target_ssh'. Expected user@host."
        return 1
    fi

    if [ -z "$target_pass" ]; then
        read -s -p "Enter SSH password for $SSH_USER@$SSH_HOST: " target_pass
        echo ""
    fi

    echo "Preparing remote directory on $SSH_HOST (removing busy binaries)..."
    expect -c "
        set timeout 15
        spawn ssh -o StrictHostKeyChecking=no $SSH_USER@$SSH_HOST \"rm -f /root/aether-daemon /root/aether-sandbox /root/aether-cli /root/aether-bundler\"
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

    echo "Uploading binaries to $SSH_HOST:/root/ using user '$SSH_USER' via scp..."
    expect -c "
        set timeout 300
        spawn scp -o StrictHostKeyChecking=no release/aether-daemon release/aether-sandbox release/aether-cli release/aether-bundler $SSH_USER@$SSH_HOST:/root/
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

    echo "Success! All binaries uploaded to /root/ on $SSH_HOST."
}

SERVER_FILTER=""
if [ "$1" = "--server" ] && [ -n "$2" ]; then
    SERVER_FILTER="$2"
fi

if [ -z "$SERVER_FILTER" ] || [ "$SERVER_FILTER" = "1" ]; then
    upload_to_server "$ssh" "$pass"
fi

if [ -n "$ssh2" ] && ( [ -z "$SERVER_FILTER" ] || [ "$SERVER_FILTER" = "2" ] ); then
    upload_to_server "$ssh2" "$pass2"
fi


