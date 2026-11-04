#!/bin/bash
set -e
cd "$(dirname "${BASH_SOURCE[0]}")/.."

CRATES=("aether-common" "aether-cli" "aether-daemon" "aether-sandbox" "aether-bundler")

# Read current version from aether-common/Cargo.toml
CURRENT_VERSION=$(grep '^version = ' aether-common/Cargo.toml | head -1 | cut -d '"' -f 2)

if [ -z "$CURRENT_VERSION" ]; then
    echo "Error: Could not determine current version from aether-common/Cargo.toml"
    exit 1
fi

show_help() {
    echo "Aether Version Manager"
    echo "Usage: ./dev/bump-version.sh [patch|minor|major|<version>] [options]"
    echo ""
    echo "Options:"
    echo "  patch, --patch       Increment patch number (default, e.g. 0.1.0 -> 0.1.1)"
    echo "  minor, --minor       Increment minor number (e.g. 0.1.0 -> 0.2.0)"
    echo "  major, --major       Increment major number (e.g. 0.1.0 -> 1.0.0)"
    echo "  <version>            Set explicit version (e.g. 0.1.2)"
    echo "  -c, --current        Print current version and exit"
    echo "  -h, --help           Show this help message"
}

if [ "$1" = "-c" ] || [ "$1" = "--current" ]; then
    echo "$CURRENT_VERSION"
    exit 0
fi

if [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
    show_help
    exit 0
fi

# Parse semver components
IFS='.' read -r MAJOR MINOR PATCH <<< "$CURRENT_VERSION"

TARGET="$1"
if [ -z "$TARGET" ] || [ "$TARGET" = "patch" ] || [ "$TARGET" = "--patch" ]; then
    NEW_PATCH=$((PATCH + 1))
    NEW_VERSION="${MAJOR}.${MINOR}.${NEW_PATCH}"
elif [ "$TARGET" = "minor" ] || [ "$TARGET" = "--minor" ]; then
    NEW_MINOR=$((MINOR + 1))
    NEW_VERSION="${MAJOR}.${NEW_MINOR}.0"
elif [ "$TARGET" = "major" ] || [ "$TARGET" = "--major" ]; then
    NEW_MAJOR=$((MAJOR + 1))
    NEW_VERSION="${NEW_MAJOR}.0.0"
elif [[ "$TARGET" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    NEW_VERSION="$TARGET"
else
    echo "Error: Unrecognized version or target '$TARGET'."
    show_help
    exit 1
fi

echo "Bumping Aether version: $CURRENT_VERSION -> $NEW_VERSION"

# Update each crate's Cargo.toml
for crate in "${CRATES[@]}"; do
    FILE="$crate/Cargo.toml"
    if [ -f "$FILE" ]; then
        # Replace only the package version
        sed -i.bak -E "s/^(version = \")[0-9]+\.[0-9]+\.[0-9]+(\")/\1$NEW_VERSION\2/" "$FILE"
        rm -f "$FILE.bak"
        echo "  - Updated $FILE to $NEW_VERSION"
    else
        echo "  ! Warning: $FILE not found, skipping..."
    fi
done

# Update Cargo.lock files if cargo is available
if command -v cargo &> /dev/null; then
    echo "Updating Cargo.lock files..."
    for crate in "${CRATES[@]}"; do
        if [ -d "$crate" ]; then
            (cd "$crate" && cargo check --quiet 2>/dev/null || true)
        fi
    done
fi

echo "Successfully updated all crates to Aether v$NEW_VERSION."
