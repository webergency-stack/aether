#!/bin/bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Default values
TARGET_ARCH=""
BUMP_VERSION=false
OUT_DIR="release"
BINARIES=("aether-daemon" "aether-sandbox" "aether-cli" "aether-bundler" "aether-ingress")

show_help() {
    echo "Aether Binary Builder"
    echo "Usage: ./dev/build-binaries.sh [options]"
    echo ""
    echo "Options:"
    echo "  --arch <amd64|arm64>   Cross-compile static musl binaries using cargo-zigbuild"
    echo "  --native               Build natively for the host system using local cargo"
    echo "  --bump                 Increment patch version before building"
    echo "  -h, --help             Show this help message"
}

# Parse arguments
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --arch)
            if [[ "$#" -lt 2 ]] || [[ -z "${2:-}" ]]; then
                echo "Error: --arch requires a value ('amd64' or 'arm64')." >&2
                show_help >&2
                exit 1
            fi
            TARGET_ARCH="$2"
            shift
            ;;
        --arch=*)
            TARGET_ARCH="${1#*=}"
            if [[ -z "$TARGET_ARCH" ]]; then
                echo "Error: --arch requires a value ('amd64' or 'arm64')." >&2
                show_help >&2
                exit 1
            fi
            ;;
        --native) TARGET_ARCH="native" ;;
        --bump|--patch) BUMP_VERSION=true ;;
        -h|--help) show_help; exit 0 ;;
        *)
            echo "Unknown option: $1" >&2
            show_help >&2
            exit 1
            ;;
    esac
    shift
done

if [ ! -d "../core" ]; then
    echo "Error: Sibling repository ../core not found (required by Cargo.toml workspace dependencies)." >&2
    exit 1
fi

if [ "$BUMP_VERSION" = true ]; then
    ./dev/bump-version.sh
fi

if [ -z "$TARGET_ARCH" ]; then
    echo "No target architecture specified. Defaulting to native build."
    TARGET_ARCH="native"
fi

mkdir -p "$OUT_DIR"

if [ "$TARGET_ARCH" = "native" ]; then
    echo "Building workspace natively for host system..."
    cargo build --workspace --release

    for bin in "${BINARIES[@]}"; do
        src="target/release/${bin}"
        if [ ! -f "$src" ]; then
            echo "Error: Expected binary not found: $src" >&2
            exit 1
        fi
        cp "$src" "${OUT_DIR}/${bin}"
        chmod 0755 "${OUT_DIR}/${bin}"
    done

    echo "Success! Binaries built and copied to ./${OUT_DIR}/"
    ls -lh "./${OUT_DIR}/"
else
    # Cross-compilation build for target arch using cargo-zigbuild
    case "$TARGET_ARCH" in
        amd64|x86_64)
            TARGET_TRIPLE="x86_64-unknown-linux-musl"
            ;;
        arm64|aarch64)
            TARGET_TRIPLE="aarch64-unknown-linux-musl"
            ;;
        *)
            echo "Error: Unsupported architecture: $TARGET_ARCH. Must be 'amd64' or 'arm64'." >&2
            exit 1
            ;;
    esac

    echo "Building workspace for target architecture: $TARGET_ARCH ($TARGET_TRIPLE) using cargo-zigbuild..."

    # Configure path to include Homebrew rustup, zig, and cargo bin
    export PATH="$HOME/.cargo/bin:/opt/homebrew/opt/rustup/bin:$PATH"

    if ! command -v cargo-zigbuild &> /dev/null; then
        echo "Error: cargo-zigbuild is not installed." >&2
        echo "Install it with: cargo install cargo-zigbuild" >&2
        exit 1
    fi

    if ! command -v zig &> /dev/null; then
        echo "Error: zig is not installed (required by cargo-zigbuild)." >&2
        exit 1
    fi

    if ! rustup target list --installed | grep -qx "$TARGET_TRIPLE"; then
        echo "Adding target $TARGET_TRIPLE via rustup..."
        rustup target add "$TARGET_TRIPLE"
    fi

    cargo zigbuild --workspace --target "$TARGET_TRIPLE" --release

    for bin in "${BINARIES[@]}"; do
        src="target/${TARGET_TRIPLE}/release/${bin}"
        if [ ! -f "$src" ]; then
            echo "Error: Expected binary not found: $src" >&2
            exit 1
        fi
        cp "$src" "${OUT_DIR}/${bin}"
        chmod 0755 "${OUT_DIR}/${bin}"
    done

    echo "Success! Binaries for $TARGET_ARCH ($TARGET_TRIPLE) are available in: ./${OUT_DIR}/"
    ls -lh "./${OUT_DIR}/"
fi
