#!/bin/bash
set -e
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Default values
TARGET_ARCH=""
ENGINE="docker"

# Check if podman is installed instead of docker
if command -v podman &> /dev/null; then
    ENGINE="podman"
fi

show_help() {
    echo "Aether Binary Builder"
    echo "Usage: ./build-binaries.sh [options]"
    echo ""
    echo "Options:"
    echo "  --arch <amd64|arm64>   Build for a specific target architecture (uses container-based build)"
    echo "  --native               Build natively for the host system using local cargo"
    echo "  --bump                 Increment patch version before building (e.g. 0.1.0 -> 0.1.1)"
    echo "  -h, --help             Show this help message"
}

BUMP_VERSION=false

# Parse arguments
while [[ "$#" -gt 0 ]]; do
    case $1 in
        --arch) TARGET_ARCH="$2"; shift ;;
        --native) TARGET_ARCH="native" ;;
        --bump|--patch) BUMP_VERSION=true ;;
        -h|--help) show_help; exit 0 ;;
        *) echo "Unknown option: $1"; show_help; exit 1 ;;
    esac
    shift
done

if [ "$BUMP_VERSION" = true ]; then
    ./dev/bump-version.sh
fi

if [ -z "$TARGET_ARCH" ]; then
    # Auto-detect container status
    if ! $ENGINE info &> /dev/null; then
        echo "No running container engine ($ENGINE) detected. Defaulting to native build."
        TARGET_ARCH="native"
    else
        TARGET_ARCH="native"
    fi
fi

if [ "$TARGET_ARCH" = "native" ]; then
    echo "Building natively for host system..."
    
    echo "--> Building aether-daemon..."
    cd aether-daemon && cargo build --release
    cd ..
    
    echo "--> Building aether-sandbox..."
    cd aether-sandbox && cargo build --release
    cd ..
    
    echo "--> Building aether-cli..."
    cd aether-cli && cargo build --release
    cd ..
    
    echo "--> Building aether-bundler..."
    cd aether-bundler && cargo build --release
    cd ..
    
    mkdir -p release
    cp aether-daemon/target/release/aether-daemon release/
    cp aether-sandbox/target/release/aether-sandbox release/
    cp aether-cli/target/release/aether-cli release/
    cp aether-bundler/target/release/aether-bundler release/
    
    echo "Success! Binaries built and copied to ./release/"
else
    # Cross-compilation build for target arch using cargo-zigbuild
    if [ "$TARGET_ARCH" != "amd64" ] && [ "$TARGET_ARCH" != "arm64" ]; then
        echo "Error: Unsupported architecture: $TARGET_ARCH. Must be 'amd64' or 'arm64'."
        exit 1
    fi
    
    TARGET_TRIPLE="x86_64-unknown-linux-musl"
    if [ "$TARGET_ARCH" = "arm64" ]; then
        TARGET_TRIPLE="aarch64-unknown-linux-musl"
    fi
    
    echo "Building for target architecture: $TARGET_ARCH ($TARGET_TRIPLE) using cargo-zigbuild..."
    
    # Configure path to include Homebrew rustup and cargo bin
    export PATH="$HOME/.cargo/bin:/opt/homebrew/opt/rustup/bin:$PATH"
    
    # Verify cargo-zigbuild is installed
    if ! command -v cargo-zigbuild &> /dev/null; then
        echo "Error: cargo-zigbuild is not installed."
        echo "Please install it by running: cargo install cargo-zigbuild"
        exit 1
    fi
    
    # Verify target is installed in rustup
    if ! rustup target list --installed | grep -q "$TARGET_TRIPLE"; then
        echo "Adding target $TARGET_TRIPLE via rustup..."
        rustup target add "$TARGET_TRIPLE"
    fi
    
    # Create output directory
    OUT_DIR="release"
    mkdir -p "$OUT_DIR"
    
    # Build each crate using zigbuild
    echo "--> Compiling aether-daemon..."
    cd aether-daemon && cargo zigbuild --target "$TARGET_TRIPLE" --release
    cd ..
    
    echo "--> Compiling aether-sandbox..."
    cd aether-sandbox && cargo zigbuild --target "$TARGET_TRIPLE" --release
    cd ..
    
    echo "--> Compiling aether-cli..."
    cd aether-cli && cargo zigbuild --target "$TARGET_TRIPLE" --release
    cd ..
    
    echo "--> Compiling aether-bundler..."
    cd aether-bundler && cargo zigbuild --target "$TARGET_TRIPLE" --release
    cd ..
    
    # Copy binaries to release folder
    cp aether-daemon/target/"$TARGET_TRIPLE"/release/aether-daemon "$OUT_DIR/"
    cp aether-sandbox/target/"$TARGET_TRIPLE"/release/aether-sandbox "$OUT_DIR/"
    cp aether-cli/target/"$TARGET_TRIPLE"/release/aether-cli "$OUT_DIR/"
    cp aether-bundler/target/"$TARGET_TRIPLE"/release/aether-bundler "$OUT_DIR/"
    
    echo "Success! Binaries for $TARGET_ARCH are available in: ./$OUT_DIR/"
    ls -lh "./$OUT_DIR/"
fi
