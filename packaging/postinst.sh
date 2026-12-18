#!/bin/sh
# Kavix post-install (idempotent). Usage: postinst.sh [--chroot] [--refresh-baseline]
#   --chroot  : inside the ISO build (enable units, but do not start anything)
set -eu

CHROOT=0
REFRESH=0
for arg in "$@"; do
  case "$arg" in
    --chroot) CHROOT=1 ;;
    --refresh-baseline) REFRESH=1 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "postinst: run as root (sudo)" >&2; exit 3; }

# 1. unprivileged service account
getent group kavix >/dev/null 2>&1 || groupadd --system kavix
getent passwd kavix >/dev/null 2>&1 || useradd --system --gid kavix --no-create-home \
    --home-dir /nonexistent --shell /usr/sbin/nologin kavix

# 2. state dirs: daemon data (kavix only) and the root-only quarantine vault
install -d -o kavix -g kavix -m 0750 /var/lib/kavix
install -d -o root -g root -m 0700 /var/lib/kavix-quarantine

# 3. ClamAV: don't double RAM during signature reloads; allow 100M INSTREAM scans (kavixd's fallback when
#    AppArmor rejects fds passed from its sandboxed mount namespace); fix DB ownership if databases were copied in
CONF=/etc/clamav/clamd.conf
if [ -f "$CONF" ]; then
  if grep -q '^ConcurrentDatabaseReload' "$CONF"; then
    sed -i 's/^ConcurrentDatabaseReload.*/ConcurrentDatabaseReload no/' "$CONF"
  else
    echo 'ConcurrentDatabaseReload no' >> "$CONF"
  fi
  if grep -q '^StreamMaxLength' "$CONF"; then
    sed -i 's/^StreamMaxLength.*/StreamMaxLength 100M/' "$CONF"
  else
    echo 'StreamMaxLength 100M' >> "$CONF"
  fi
fi
if getent passwd clamav >/dev/null 2>&1 && ls /var/lib/clamav/*.c[lv]d >/dev/null 2>&1; then
  chown clamav:clamav /var/lib/clamav/*.c[lv]d || true
fi

# 4. SUID/SGID baseline for `kavix audit`
BASE=/usr/share/kavix/suid-baseline.txt
if [ ! -s "$BASE" ] || [ "$REFRESH" -eq 1 ]; then
  find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | sort > "$BASE" || true
fi

# 5. desktop alert icon: refresh the hicolor icon cache so kavix-notify pop-ups show the Kavix icon.
#    Optional: skip quietly when gtk-update-icon-cache is not installed, and never fail the install.
if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
  gtk-update-icon-cache -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi

# 6. services
systemctl enable kavixd.service >/dev/null 2>&1 || true
systemctl enable clamav-daemon.service >/dev/null 2>&1 || true
systemctl enable clamav-freshclam.service >/dev/null 2>&1 || true

if [ "$CHROOT" -eq 0 ]; then
  systemctl daemon-reload
  sysctl --system >/dev/null 2>&1 || true
  systemctl restart clamav-daemon.service 2>/dev/null || true
  systemctl restart kavixd.service
  echo "kavixd started — check with: kavix status"
  echo "desktop alerts start at next login (or run: kavix-notify &)"
fi
