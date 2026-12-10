#!/usr/bin/env bash
# Builds a native Debian/Ubuntu .deb package for Linux desktops & servers.
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${1:-0.2.0}"
DEB_ARCH="${2:-amd64}"
BIN_DIR="${3:-${ROOT_DIR}/target/release}"
OUT_DIR="${4:-${ROOT_DIR}/dist}"

PKG_DIR="${OUT_DIR}/deb-stage-${DEB_ARCH}"
rm -rf "$PKG_DIR"
mkdir -p \
  "${PKG_DIR}/DEBIAN" \
  "${PKG_DIR}/usr/local/bin" \
  "${PKG_DIR}/usr/local/share/nerowire/web" \
  "${PKG_DIR}/usr/local/share/nerowire/templates" \
  "${PKG_DIR}/usr/local/share/nerowire/scenarios" \
  "${PKG_DIR}/lib/systemd/system"

cp "${BIN_DIR}/nerowire" "${PKG_DIR}/usr/local/bin/nerowire"
cp "${BIN_DIR}/wire-nethelper" "${PKG_DIR}/usr/local/bin/wire-nethelper"
chmod 0755 "${PKG_DIR}/usr/local/bin/nerowire" "${PKG_DIR}/usr/local/bin/wire-nethelper"

if [[ -d "${ROOT_DIR}/apps/web/dist" ]]; then
  cp -a "${ROOT_DIR}/apps/web/dist/." "${PKG_DIR}/usr/local/share/nerowire/web/"
fi
cp -a "${ROOT_DIR}/templates/." "${PKG_DIR}/usr/local/share/nerowire/templates/"
cp -a "${ROOT_DIR}/scenarios/." "${PKG_DIR}/usr/local/share/nerowire/scenarios/"
cp "${ROOT_DIR}/packaging/systemd/"*.service "${PKG_DIR}/lib/systemd/system/"

cat >"${PKG_DIR}/DEBIAN/control" <<EOF
Package: nerowire
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Nero Wire Contributors <maintainers@nerowire.dev>
Depends: libc6
Recommends: iproute2, nftables
Homepage: https://github.com/zarya8096-max/nero-wire
Description: Open Source Network Engineering, Simulation & Testing Platform
 Nero Wire provides a deterministic discrete-event network simulator,
 scoped CAP_NET_ADMIN Linux isolation helper (wire-nethelper), Packet Inspector,
 Network Doctor, Chaos Engine, REST/WebSocket API, 40-tool MCP server, and Web UI.
EOF

cat >"${PKG_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if ! id -u nerowire >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/nerowire --create-home --shell /usr/sbin/nologin nerowire || true
fi
mkdir -p /var/lib/nerowire /etc/nerowire
chown nerowire:nerowire /var/lib/nerowire
chmod 0750 /var/lib/nerowire
if [ ! -f /etc/nerowire/server.env ]; then
  TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat >/etc/nerowire/server.env <<ENVEOF
NEROWIRE_BIND=127.0.0.1:7878
NEROWIRE_API_TOKEN=${TOKEN}
ENVEOF
  chown root:nerowire /etc/nerowire/server.env
  chmod 0640 /etc/nerowire/server.env
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/postinst"

cat >"${PKG_DIR}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop nerowire-server nerowire-nethelper 2>/dev/null || true
fi
if [ -x /usr/local/bin/wire-nethelper ]; then
  /usr/local/bin/wire-nethelper --ledger /var/lib/nerowire/ledger.json --reconcile-orphans || true
fi
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/prerm"

mkdir -p "$OUT_DIR"
find "$PKG_DIR" -type d -exec chmod 0755 {} +
find "${PKG_DIR}/usr/local/share/nerowire" -type f -exec chmod 0644 {} +
chmod 0644 "${PKG_DIR}/DEBIAN/control" "${PKG_DIR}/lib/systemd/system/"*.service
chmod 0755 "${PKG_DIR}/DEBIAN/postinst" "${PKG_DIR}/DEBIAN/prerm" \
  "${PKG_DIR}/usr/local/bin/nerowire" "${PKG_DIR}/usr/local/bin/wire-nethelper"

DEB_PATH="${OUT_DIR}/nerowire_${VERSION}_${DEB_ARCH}.deb"
dpkg-deb --build --root-owner-group "$PKG_DIR" "$DEB_PATH"
rm -rf "$PKG_DIR"
(cd "$OUT_DIR" && sha256sum "$(basename "$DEB_PATH")" > "$(basename "$DEB_PATH").sha256")
echo "Built Debian package: $DEB_PATH"
