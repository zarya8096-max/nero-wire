#!/usr/bin/env bash
set -euo pipefail

PREFIX="${NEROWIRE_PREFIX:-/usr/local}"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Run uninstall.sh as root (sudo bash uninstall.sh)." >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now nerowire-server nerowire-nethelper 2>/dev/null || true
  rm -f /etc/systemd/system/nerowire-server.service /etc/systemd/system/nerowire-nethelper.service
  systemctl daemon-reload || true
fi

# Safely clean any Nero Wire nw-* lab resources before removing helper
if [[ -x "${PREFIX}/bin/wire-nethelper" ]]; then
  "${PREFIX}/bin/wire-nethelper" --ledger /var/lib/nerowire/ledger.json --reconcile-orphans || true
fi

rm -f "${PREFIX}/bin/nerowire" "${PREFIX}/bin/wire-nethelper"
rm -rf "${PREFIX}/share/nerowire"
echo "Nero Wire uninstalled cleanly. User data in /var/lib/nerowire and /etc/nerowire was preserved."
