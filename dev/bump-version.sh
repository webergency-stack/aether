#!/bin/bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

CRATES=("aether-common" "aether-cli" "aether-daemon" "aether-sandbox" "aether-bundler")

read_section_version() {
    local file="$1"
    local section="$2"
    [ -f "$file" ] || return 0
    awk -v sec="[$section]" '
        $0 == sec { in_sec=1; next }
        /^\[/ { in_sec=0 }
        in_sec && /^version[[:space:]]*=/ {
            sub(/^[^"]*"/, "")
            sub(/".*$/, "")
            print
            exit
        }
    ' "$file"
}

update_section_version() {
    local file="$1"
    local section="$2"
    local new_ver="$3"
    local tmp
    tmp=$(mktemp)
    if awk -v sec="[$section]" -v ver="$new_ver" '
        $0 == sec { in_sec=1; print; next }
        /^\[/ { in_sec=0 }
        in_sec && /^version[[:space:]]*=[[:space:]]*"[0-9]+\.[0-9]+\.[0-9]+/ {
            print "version = \"" ver "\""
            updated=1
            next
        }
        { print }
        END { if (!updated) exit 2 }
    ' "$file" > "$tmp"; then
        mv "$tmp" "$file"
        return 0
    else
        local status=$?
        rm -f "$tmp"
        return "$status"
    fi
}

# Read current version from workspace Cargo.toml, falling back to crates/aether-common/Cargo.toml
CURRENT_VERSION=$(read_section_version "Cargo.toml" "workspace.package")
if [ -z "$CURRENT_VERSION" ]; then
    CURRENT_VERSION=$(read_section_version "crates/aether-common/Cargo.toml" "package")
fi

if [ -z "$CURRENT_VERSION" ]; then
    echo "Error: Could not determine current version from Cargo.toml or crates/aether-common/Cargo.toml" >&2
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

TARGET="${1:-}"

if [ "$TARGET" = "-c" ] || [ "$TARGET" = "--current" ]; then
    echo "$CURRENT_VERSION"
    exit 0
fi

if [ "$TARGET" = "-h" ] || [ "$TARGET" = "--help" ]; then
    show_help
    exit 0
fi

# Parse semver components (strip optional prerelease/build metadata for bumping)
BASE_VERSION="${CURRENT_VERSION%%[-+]*}"
IFS='.' read -r MAJOR MINOR PATCH <<< "$BASE_VERSION"

if [ -z "$TARGET" ] || [ "$TARGET" = "patch" ] || [ "$TARGET" = "--patch" ]; then
    NEW_PATCH=$((PATCH + 1))
    NEW_VERSION="${MAJOR}.${MINOR}.${NEW_PATCH}"
elif [ "$TARGET" = "minor" ] || [ "$TARGET" = "--minor" ]; then
    NEW_MINOR=$((MINOR + 1))
    NEW_VERSION="${MAJOR}.${NEW_MINOR}.0"
elif [ "$TARGET" = "major" ] || [ "$TARGET" = "--major" ]; then
    NEW_MAJOR=$((MAJOR + 1))
    NEW_VERSION="${NEW_MAJOR}.0.0"
elif [[ "$TARGET" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    NEW_VERSION="$TARGET"
else
    echo "Error: Unrecognized version or target '$TARGET'." >&2
    show_help
    exit 1
fi

echo "Bumping Aether version: $CURRENT_VERSION -> $NEW_VERSION"

# Update root [workspace.package].version if present
if [ -f "Cargo.toml" ]; then
    if update_section_version "Cargo.toml" "workspace.package" "$NEW_VERSION"; then
        echo "  - Updated Cargo.toml [workspace.package] to $NEW_VERSION"
    else
        echo "  ! Note: Cargo.toml has no explicit [workspace.package].version, skipping..."
    fi
fi

# Update each crate's [package].version if explicitly set (skips version.workspace = true)
for crate in "${CRATES[@]}"; do
    FILE="crates/$crate/Cargo.toml"
    if [ -f "$FILE" ]; then
        if update_section_version "$FILE" "package" "$NEW_VERSION"; then
            echo "  - Updated $FILE to $NEW_VERSION"
        else
            echo "  - Skipped $FILE (inherits workspace version or has no explicit version)"
        fi
    else
        echo "  ! Warning: $FILE not found, skipping..."
    fi
done

# Refresh workspace Cargo.lock if cargo is available
if command -v cargo &> /dev/null; then
    echo "Updating Cargo.lock..."
    cargo check --workspace --quiet 2>/dev/null || true
fi

echo "Successfully updated Aether workspace to v$NEW_VERSION."
