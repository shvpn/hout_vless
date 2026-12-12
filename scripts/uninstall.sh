#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (e.g. sudo $0)" >&2
  exit 1
fi

PURGE=false
if [[ "${1:-}" == "--purge" ]]; then
  PURGE=true
fi

echo "==> Stopping and disabling hout-vless.service..."
systemctl disable --now hout-vless.service 2>/dev/null || true
rm -f /etc/systemd/system/hout-vless.service
systemctl daemon-reload

echo "==> Removing binary..."
rm -f /usr/local/bin/hout-vless

if [[ "$PURGE" == true ]]; then
  echo "==> Purging /etc/hout-vless, /var/lib/hout-vless, sysctl tuning, and system user..."
  rm -rf /etc/hout-vless /var/lib/hout-vless /etc/sysctl.d/99-hout-vless-network.conf
  sysctl --system >/dev/null 2>&1 || true
  userdel hout-vless 2>/dev/null || true
else
  echo "==> Config preserved at /etc/hout-vless (pass --purge to remove it)."
fi

echo "==> Done."
