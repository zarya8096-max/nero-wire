#!/usr/bin/env bash
# Universal Nero Wire Installer for Linux Desktops & Headless Servers
# Supports Ubuntu, Debian, Fedora, RHEL/Rocky/Alma, Arch, and Alpine (x86_64 & arm64)
set -euo pipefail

REPO="${NEROWIRE_REPO:-zarya8096-max/nero-wire}"
VERSION="${NEROWIRE_VERSION:-latest}"
PREFIX="${NEROWIRE_PREFIX:-/usr/local}"
ENABLE_SYSTEMD="${NEROWIRE_ENABLE_SYSTEMD:-1}"
LOCAL_BUNDLE_DIR="${NEROWIRE_BUNDLE_DIR:-}"

log() { printf '\033[1;36m[nerowire-install]\033[0m %s\n' "$*"; }
err() { printf '\033[1;31m[nerowire-install ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

if [[ "$(uname -s)" != "Linux" ]]; then
  err "This installer targets Linux servers and desktops (detected $(uname -s))."
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  err "Please run as root (e.g. 'sudo bash install.sh') so binaries and systemd services can be installed cleanly."
fi

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) err "Unsupported CPU architecture: $RAW_ARCH (supported: x86_64, arm64)" ;;
esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ -n "$LOCAL_BUNDLE_DIR" && -d "$LOCAL_BUNDLE_DIR" ]]; then
  log "Installing from local bundle directory: $LOCAL_BUNDLE_DIR"
  SRC_DIR="$LOCAL_BUNDLE_DIR"
else
  if [[ "$VERSION" == "latest" ]]; then
    URL="https://github.com/${REPO}/releases/latest/download/nerowire-linux-${ARCH}.tar.gz"
  else
    URL="https://github.com/${REPO}/releases/download/${VERSION}/nerowire-linux-${ARCH}.tar.gz"
  fi
  log "Downloading Nero Wire (${ARCH}) from ${URL} ..."
  curl -fsSL "$URL" -o "${TMP_DIR}/nerowire.tar.gz" || err "Failed to download release archive from ${URL}. You can also build from source with 'cargo build --release'."
  tar -xzf "${TMP_DIR}/nerowire.tar.gz" -C "${TMP_DIR}"
  BIN_FOUND="$(find "$TMP_DIR" -maxdepth 4 -path '*/bin/nerowire' -type f | head -n 1)"
  [[ -n "$BIN_FOUND" ]] || err "Archive layout error: could not locate bin/nerowire"
  SRC_DIR="$(dirname "$(dirname "$BIN_FOUND")")"
fi

log "Installing binaries to ${PREFIX}/bin ..."
install -d -m 0755 "${PREFIX}/bin" "${PREFIX}/share/nerowire/web" "${PREFIX}/share/nerowire/templates" "${PREFIX}/share/nerowire/scenarios"
install -m 0755 "${SRC_DIR}/bin/nerowire" "${PREFIX}/bin/nerowire"
if [[ -f "${SRC_DIR}/bin/wire-nethelper" ]]; then
  install -m 0755 "${SRC_DIR}/bin/wire-nethelper" "${PREFIX}/bin/wire-nethelper"
fi

if [[ -d "${SRC_DIR}/share/nerowire/web" ]]; then
  cp -a "${SRC_DIR}/share/nerowire/web/." "${PREFIX}/share/nerowire/web/"
fi
if [[ -d "${SRC_DIR}/share/nerowire/templates" ]]; then
  cp -a "${SRC_DIR}/share/nerowire/templates/." "${PREFIX}/share/nerowire/templates/"
fi
if [[ -d "${SRC_DIR}/share/nerowire/scenarios" ]]; then
  cp -a "${SRC_DIR}/share/nerowire/scenarios/." "${PREFIX}/share/nerowire/scenarios/"
fi
find "${PREFIX}/share/nerowire" -type d -exec chmod 0755 {} +
find "${PREFIX}/share/nerowire" -type f -exec chmod 0644 {} +

# Create dedicated unprivileged system user for Nero Wire
if ! id -u nerowire >/dev/null 2>&1; then
  log "Creating system user 'nerowire' ..."
  useradd --system --home-dir /var/lib/nerowire --create-home --shell /usr/sbin/nologin nerowire 2>/dev/null \
    || adduser -S -D -h /var/lib/nerowire nerowire 2>/dev/null || true
fi

install -d -m 0750 -o nerowire -g nerowire /var/lib/nerowire /etc/nerowire
if [[ ! -f /etc/nerowire/server.env ]]; then
  TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat >/etc/nerowire/server.env <<EOF
# Nero Wire Server Environment Configuration
# Default binds strictly to loopback. To expose on LAN/Server IP, set NEROWIRE_BIND=0.0.0.0:7878
# and keep NEROWIRE_API_TOKEN set to a strong secret.
NEROWIRE_BIND=127.0.0.1:7878
NEROWIRE_API_TOKEN=${TOKEN}
EOF
  chown root:nerowire /etc/nerowire/server.env
  chmod 0640 /etc/nerowire/server.env
  log "Generated /etc/nerowire/server.env (mode 0640, loopback default)."
fi

if [[ "$ENABLE_SYSTEMD" == "1" ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /etc/systemd/system ]]; then
  if [[ -f "${SRC_DIR}/systemd/nerowire-server.service" ]]; then
    install -m 0644 "${SRC_DIR}/systemd/nerowire-server.service" /etc/systemd/system/nerowire-server.service
  fi
  if [[ -f "${SRC_DIR}/systemd/nerowire-nethelper.service" ]]; then
    install -m 0644 "${SRC_DIR}/systemd/nerowire-nethelper.service" /etc/systemd/system/nerowire-nethelper.service
  fi
  systemctl daemon-reload
  log "Installed systemd services: nerowire-server.service & nerowire-nethelper.service"
  log "Enable & start with: sudo systemctl enable --now nerowire-server nerowire-nethelper"
fi

log "Installation complete! Verifying host capabilities:"
"${PREFIX}/bin/nerowire" --version
"${PREFIX}/bin/nerowire" capabilities || true
