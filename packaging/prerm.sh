#!/bin/sh
# Stop and disable kavixd. Data in /var/lib/kavix and the vault are kept unless --purge.
set -u
systemctl disable --now kavixd.service >/dev/null 2>&1 || true
if [ "${1:-}" = "--purge" ]; then
  rm -rf /var/lib/kavix /etc/kavix
  echo "purged /var/lib/kavix and /etc/kavix (the vault /var/lib/kavix-quarantine is kept on purpose)"
fi
