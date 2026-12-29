#!/bin/sh
# POSIX installer script for Aether (Webergency Stack)
set -eu

SERVICE="aether"
UNIT_NAME="aether-daemon"
INGRESS_UNIT_NAME="aether-ingress"
DAEMON_BIN="aether-daemon"
BINARIES="aether-daemon aether-sandbox aether-cli aether-bundler aether-ingress"
REPO="webergency-stack/aether"
PREFIX="/usr/local"
VERSION="latest"
INSTALL_SYSTEMD=0

usage() {
  cat <<EOF
Usage: $0 [OPTIONS]

Options:
  --prefix <path>     Installation prefix (default: /usr/local)
  --version <ver>     Release version to install (default: latest)
  --systemd           Install and enable systemd unit on Linux
  -h, --help          Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        echo "Error: --prefix requires a path argument" >&2
        exit 1
      fi
      PREFIX="$2"
      shift 2
      ;;
    --prefix=*)
      PREFIX="${1#*=}"
      if [ -z "$PREFIX" ]; then
        echo "Error: --prefix requires a non-empty path" >&2
        exit 1
      fi
      shift
      ;;
    --version)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        echo "Error: --version requires a version argument" >&2
        exit 1
      fi
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      if [ -z "$VERSION" ]; then
        echo "Error: --version requires a non-empty version" >&2
        exit 1
      fi
      shift
      ;;
    --systemd)
      INSTALL_SYSTEMD=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown argument '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

detect_os() {
  os_name="$(uname -s)"
  case "$os_name" in
    Linux)
      echo "Linux"
      ;;
    Darwin)
      echo "Darwin"
      ;;
    *)
      echo "Error: Unsupported operating system '$os_name' (expected Linux or Darwin)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  arch_name="$(uname -m)"
  case "$arch_name" in
    x86_64|amd64)
      echo "x86_64"
      ;;
    aarch64|arm64)
      echo "aarch64"
      ;;
    *)
      echo "Error: Unsupported architecture '$arch_name' (expected x86_64 or aarch64)" >&2
      exit 1
      ;;
  esac
}

resolve_target() {
  os="$1"
  arch="$2"
  case "${os}-${arch}" in
    Linux-x86_64)
      echo "x86_64-unknown-linux-musl"
      ;;
    Linux-aarch64)
      echo "aarch64-unknown-linux-musl"
      ;;
    Darwin-x86_64)
      echo "x86_64-apple-darwin"
      ;;
    Darwin-aarch64)
      echo "aarch64-apple-darwin"
      ;;
    *)
      echo "Error: Unsupported target combination ${os}-${arch}" >&2
      exit 1
      ;;
  esac
}

verify_sha256() {
  archive_file="$1"
  sums_file="$2"
  archive_base="$(basename "$archive_file")"
  expected="$(awk -v f="$archive_base" '{name=$2; sub(/^\*/, "", name); if (name == f) {print $1; exit}}' "$sums_file")"
  if [ -z "$expected" ]; then
    echo "Error: Checksum for $archive_base not found in $sums_file" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$archive_file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$archive_file" | awk '{print $1}')"
  else
    echo "Error: Neither sha256sum nor shasum found for SHA-256 verification" >&2
    exit 1
  fi
  if [ "$expected" != "$actual" ]; then
    echo "Error: SHA-256 checksum mismatch for $archive_base" >&2
    echo "  Expected: $expected" >&2
    echo "  Actual:   $actual" >&2
    exit 1
  fi
  echo "Verified SHA-256 checksum for $archive_base"
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
TARGET="$(resolve_target "$OS" "$ARCH")"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BUNDLE_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." 2>/dev/null && pwd || pwd)"

TMP_DIR=""
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT INT TERM

SOURCE_DIR=""
if [ -f "${BUNDLE_ROOT}/${DAEMON_BIN}" ]; then
  SOURCE_DIR="$BUNDLE_ROOT"
elif [ -f "${SCRIPT_DIR}/${DAEMON_BIN}" ]; then
  SOURCE_DIR="$SCRIPT_DIR"
elif [ -f "${BUNDLE_ROOT}/release/${DAEMON_BIN}" ]; then
  SOURCE_DIR="${BUNDLE_ROOT}/release"
elif [ -f "${BUNDLE_ROOT}/target/release/${DAEMON_BIN}" ]; then
  SOURCE_DIR="${BUNDLE_ROOT}/target/release"
else
  if ! command -v curl >/dev/null 2>&1; then
    echo "Error: curl is required to download Aether release archives" >&2
    exit 1
  fi
  TMP_DIR="$(mktemp -d)"
  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
    curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"
    TARBALL="$(awk -v tgt="-${TARGET}.tar.gz" '{name=$2; sub(/^\*/, "", name); if (length(name) > length(tgt) && substr(name, length(name)-length(tgt)+1) == tgt) {print name; exit}}' "${TMP_DIR}/SHA256SUMS")"
    if [ -z "$TARBALL" ]; then
      echo "Error: Could not find a release archive for target ${TARGET} in SHA256SUMS" >&2
      exit 1
    fi
  else
    case "$VERSION" in
      v*) VERSION_TAG="$VERSION" ;;
      *) VERSION_TAG="v${VERSION}" ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION_TAG}"
    TARBALL="${SERVICE}-${VERSION_TAG}-${TARGET}.tar.gz"
    curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"
  fi
  curl -fsSL "${BASE_URL}/${TARBALL}" -o "${TMP_DIR}/${TARBALL}"
  verify_sha256 "${TMP_DIR}/${TARBALL}" "${TMP_DIR}/SHA256SUMS"
  tar -xzf "${TMP_DIR}/${TARBALL}" -C "$TMP_DIR"
  ARCHIVE_TOP_DIR="$(tar -tzf "${TMP_DIR}/${TARBALL}" | head -n 1 | cut -d/ -f1)"
  if [ -n "$ARCHIVE_TOP_DIR" ] && [ -d "${TMP_DIR}/${ARCHIVE_TOP_DIR}" ]; then
    SOURCE_DIR="${TMP_DIR}/${ARCHIVE_TOP_DIR}"
  else
    SOURCE_DIR="$TMP_DIR"
  fi
fi

if [ ! -f "${SOURCE_DIR}/${DAEMON_BIN}" ]; then
  echo "Error: Could not locate ${DAEMON_BIN} in ${SOURCE_DIR}" >&2
  exit 1
fi

LIB_DIR="${PREFIX}/lib/${SERVICE}"
BIN_DIR="${PREFIX}/bin"

# Remove stale binaries from legacy /usr/local/bin layout
mkdir -p "$LIB_DIR" "$BIN_DIR"
for bin in $BINARIES; do
  if [ -f "${BIN_DIR}/${bin}" ] && [ ! -L "${BIN_DIR}/${bin}" ]; then
    rm -f "${BIN_DIR}/${bin}"
    echo "Removed legacy binary ${BIN_DIR}/${bin}"
  fi
done

for bin in $BINARIES; do
  if [ -f "${SOURCE_DIR}/${bin}" ]; then
    install -m 0755 "${SOURCE_DIR}/${bin}" "${LIB_DIR}/${bin}"
    echo "Installed ${LIB_DIR}/${bin}"
  elif [ "$bin" = "aether-sandbox" ]; then
    echo "Warning: ${bin} not found in ${SOURCE_DIR}; container/task spawning requires it alongside ${DAEMON_BIN}" >&2
  elif [ "$bin" = "aether-ingress" ]; then
    echo "Warning: ${bin} not found in ${SOURCE_DIR}; built-in TLS/HTTP ingress requires it alongside ${DAEMON_BIN}" >&2
  fi
done

if [ -f "${LIB_DIR}/aether-cli" ]; then
  ln -sf "${LIB_DIR}/aether-cli" "${BIN_DIR}/aether"
  echo "Linked ${BIN_DIR}/aether -> ${LIB_DIR}/aether-cli"
fi

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
  if [ "$OS" != "Linux" ]; then
    echo "Error: --systemd is only supported on Linux" >&2
    exit 1
  fi
  UNIT_SRC=""
  if [ -f "${SOURCE_DIR}/packaging/${UNIT_NAME}.service" ]; then
    UNIT_SRC="${SOURCE_DIR}/packaging/${UNIT_NAME}.service"
  elif [ -f "${BUNDLE_ROOT}/packaging/${UNIT_NAME}.service" ]; then
    UNIT_SRC="${BUNDLE_ROOT}/packaging/${UNIT_NAME}.service"
  else
    echo "Error: Could not find packaging/${UNIT_NAME}.service" >&2
    exit 1
  fi

  mkdir -p "/etc/${SERVICE}" "/var/lib/${SERVICE}/instances" "/var/lib/${SERVICE}/backups" "/var/log/${SERVICE}" "/etc/systemd/system"
  chmod 0700 "/etc/${SERVICE}"

  # Clean up legacy standalone aether.service unit file so Alias=aether.service can link cleanly
  if [ -f "/etc/systemd/system/${SERVICE}.service" ] && [ ! -L "/etc/systemd/system/${SERVICE}.service" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl disable "${SERVICE}.service" >/dev/null 2>&1 || true
    fi
    rm -f "/etc/systemd/system/${SERVICE}.service"
    echo "Removed legacy /etc/systemd/system/${SERVICE}.service (replaced by ${UNIT_NAME}.service with Alias=${SERVICE}.service)"
  fi

  sed "s|/usr/local/lib/aether/|${LIB_DIR}/|g" "$UNIT_SRC" > "/etc/systemd/system/${UNIT_NAME}.service"
  chmod 0644 "/etc/systemd/system/${UNIT_NAME}.service"
  echo "Installed systemd unit to /etc/systemd/system/${UNIT_NAME}.service"

  INGRESS_UNIT_SRC=""
  if [ -f "${SOURCE_DIR}/packaging/${INGRESS_UNIT_NAME}.service" ]; then
    INGRESS_UNIT_SRC="${SOURCE_DIR}/packaging/${INGRESS_UNIT_NAME}.service"
  elif [ -f "${BUNDLE_ROOT}/packaging/${INGRESS_UNIT_NAME}.service" ]; then
    INGRESS_UNIT_SRC="${BUNDLE_ROOT}/packaging/${INGRESS_UNIT_NAME}.service"
  fi
  if [ -n "$INGRESS_UNIT_SRC" ]; then
    sed "s|/usr/local/lib/aether/|${LIB_DIR}/|g" "$INGRESS_UNIT_SRC" > "/etc/systemd/system/${INGRESS_UNIT_NAME}.service"
    chmod 0644 "/etc/systemd/system/${INGRESS_UNIT_NAME}.service"
    echo "Installed systemd unit to /etc/systemd/system/${INGRESS_UNIT_NAME}.service"
  fi

  LOGROTATE_SRC=""
  if [ -f "${SOURCE_DIR}/packaging/${SERVICE}.logrotate" ]; then
    LOGROTATE_SRC="${SOURCE_DIR}/packaging/${SERVICE}.logrotate"
  elif [ -f "${BUNDLE_ROOT}/packaging/${SERVICE}.logrotate" ]; then
    LOGROTATE_SRC="${BUNDLE_ROOT}/packaging/${SERVICE}.logrotate"
  fi
  if [ -n "$LOGROTATE_SRC" ] && [ -d /etc/logrotate.d ]; then
    install -m 0644 "$LOGROTATE_SRC" "/etc/logrotate.d/${SERVICE}"
    echo "Installed logrotate config to /etc/logrotate.d/${SERVICE}"
  fi

  EXAMPLE_SRC=""
  if [ -f "${SOURCE_DIR}/aether.example.yml" ]; then
    EXAMPLE_SRC="${SOURCE_DIR}/aether.example.yml"
  elif [ -f "${BUNDLE_ROOT}/aether.example.yml" ]; then
    EXAMPLE_SRC="${BUNDLE_ROOT}/aether.example.yml"
  fi
  if [ -n "$EXAMPLE_SRC" ] && [ ! -f "/etc/${SERVICE}/aether.example.yml" ]; then
    install -m 0600 "$EXAMPLE_SRC" "/etc/${SERVICE}/aether.example.yml"
    echo "Installed example config to /etc/${SERVICE}/aether.example.yml"
  fi

  if [ ! -f "/etc/${SERVICE}/master.key" ]; then
    (umask 077 && head -c 32 /dev/urandom > "/etc/${SERVICE}/master.key")
    chmod 0600 "/etc/${SERVICE}/master.key"
    echo "Initialized master key at /etc/${SERVICE}/master.key"
  fi

  if [ ! -f "/etc/${SERVICE}/auth.token" ]; then
    (umask 077 && head -c 32 /dev/urandom | od -A n -v -t x1 | tr -d ' \n' > "/etc/${SERVICE}/auth.token")
    chmod 0600 "/etc/${SERVICE}/auth.token"
    echo "Generated API bearer token at /etc/${SERVICE}/auth.token"
  fi

  # Enable IPv4 forwarding so allowlisted sandbox egress routes cleanly through host NAT/nftables
  install -d -m 0755 /etc/sysctl.d
  printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/99-aether.conf
  chmod 0644 /etc/sysctl.d/99-aether.conf
  if command -v sysctl >/dev/null 2>&1; then
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  fi
  echo "Configured net.ipv4.ip_forward = 1 in /etc/sysctl.d/99-aether.conf"

  # Allow outbound routed traffic from Podman's default bridge when UFW denies routed traffic
  if command -v ufw >/dev/null 2>&1; then
    UFW_STATUS="$(ufw status verbose 2>/dev/null || true)"
    case "$UFW_STATUS" in
      *"Status: active"*)
        case "$UFW_STATUS" in
          *"deny (routed)"*|*"reject (routed)"*)
            if ! printf '%s\n' "$UFW_STATUS" | grep -iqE 'ALLOW FWD.*podman0|podman0.*ALLOW FWD'; then
              UPLINK="$(ip route show default 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
              if [ -n "$UPLINK" ]; then
                ufw route allow in on podman0 out on "$UPLINK" >/dev/null 2>&1 || true
                echo "Added UFW forward rule: allow in on podman0 out on ${UPLINK}"
              fi
            fi
            ;;
        esac
        ;;
    esac
  fi

  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now "${UNIT_NAME}.service"
    echo "Enabled and started ${UNIT_NAME}.service"
    if [ -n "$INGRESS_UNIT_SRC" ]; then
      systemctl enable --now "${INGRESS_UNIT_NAME}.service"
      echo "Enabled and started ${INGRESS_UNIT_NAME}.service"
    fi
  fi

  for dep in podman nft ip logrotate; do
    if ! command -v "$dep" >/dev/null 2>&1; then
      echo "Note: Optional/runtime tool '${dep}' not found in PATH." >&2
    fi
  done
fi
