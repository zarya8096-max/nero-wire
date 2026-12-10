#!/usr/bin/env bash
# Builds a self-contained Linux server & desktop distribution tarball + SHA256SUMS.
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${1:-0.2.0}"
ARCH="${2:-$(uname -m)}"
BIN_DIR="${3:-${ROOT_DIR}/target/release}"
OUT_DIR="${4:-${ROOT_DIR}/dist}"

case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="arm64" ;;
esac

STAGE="${OUT_DIR}/nerowire-v${VERSION}-linux-${ARCH}"
rm -rf "$STAGE"
mkdir -p "${STAGE}/bin" "${STAGE}/share/nerowire/web" "${STAGE}/share/nerowire/templates" "${STAGE}/share/nerowire/scenarios" "${STAGE}/systemd"

cp "${BIN_DIR}/nerowire" "${STAGE}/bin/nerowire"
cp "${BIN_DIR}/wire-nethelper" "${STAGE}/bin/wire-nethelper"
chmod 0755 "${STAGE}/bin/nerowire" "${STAGE}/bin/wire-nethelper"

if [[ -d "${ROOT_DIR}/apps/web/dist" ]]; then
  cp -a "${ROOT_DIR}/apps/web/dist/." "${STAGE}/share/nerowire/web/"
fi
cp -a "${ROOT_DIR}/templates/." "${STAGE}/share/nerowire/templates/"
cp -a "${ROOT_DIR}/scenarios/." "${STAGE}/share/nerowire/scenarios/"
cp "${ROOT_DIR}/packaging/systemd/"*.service "${STAGE}/systemd/"
cp "${ROOT_DIR}/packaging/linux/install.sh" "${STAGE}/install.sh"
cp "${ROOT_DIR}/packaging/linux/uninstall.sh" "${STAGE}/uninstall.sh"
cp "${ROOT_DIR}/LICENSE" "${ROOT_DIR}/README.md" "${STAGE}/"
chmod 0755 "${STAGE}/install.sh" "${STAGE}/uninstall.sh"

mkdir -p "$OUT_DIR"
find "$STAGE" -type d -exec chmod 0755 {} +
find "${STAGE}/share/nerowire" -type f -exec chmod 0644 {} +
chmod 0644 "${STAGE}/systemd/"*.service "${STAGE}/LICENSE" "${STAGE}/README.md"
TAR_PATH="${OUT_DIR}/nerowire-linux-${ARCH}.tar.gz"
tar -C "$OUT_DIR" -czf "$TAR_PATH" "nerowire-v${VERSION}-linux-${ARCH}"
rm -rf "$STAGE"
(cd "$OUT_DIR" && sha256sum "$(basename "$TAR_PATH")" > "$(basename "$TAR_PATH").sha256")
echo "Built Linux tarball: $TAR_PATH"
