#!/usr/bin/env bash
# Removes the Hyperion MME service and binary. Configuration and state are
# kept unless --purge is given.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
systemctl disable --now hyperion-mme 2>/dev/null || true
rm -f /etc/systemd/system/hyperion-mme.service /usr/local/bin/hyperion-mme /usr/local/bin/hyperion-sim \
      /etc/sysctl.d/90-hyperion-mme.conf /etc/modules-load.d/hyperion-mme.conf
systemctl daemon-reload
if [ "${1:-}" = "--purge" ]; then
  rm -rf /etc/hyperion-mme /var/lib/hyperion-mme
  userdel hyperion-mme 2>/dev/null || true
  echo "Hyperion MME removed, including configuration and subscriber data."
else
  echo "Hyperion MME removed. Kept /etc/hyperion-mme and /var/lib/hyperion-mme (use --purge to delete)."
fi
