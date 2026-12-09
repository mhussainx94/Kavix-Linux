#!/bin/bash
# Build the Kavix Linux live ISO with Kali's live-build scripts.
# Run on an up-to-date Kali VM as your normal user (build.sh asks for sudo itself when needed).
#
#   iso/build-iso.sh --smoke     plain Kali build (tests the pipeline, no Kavix) — run this first, overnight
#   iso/build-iso.sh             Kavix build
#
# Environment overrides:
#   KAVIX_BUILD_DIR (default ~/kavix-build)   VARIANT (default xfce)   DIST (default kali-last-snapshot)
#   TOOLS_META (default kali-linux-core; kali-linux-top10 if your bandwidth is good)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${KAVIX_BUILD_DIR:-$HOME/kavix-build}"
KL="$WORK/kali-live"
VARIANT="${VARIANT:-xfce}"
DIST="${DIST:-kali-last-snapshot}"
TOOLS="${TOOLS_META:-kali-linux-core}"
SMOKE=0
[ "${1:-}" = "--smoke" ] && SMOKE=1

die() { echo "build-iso: $*" >&2; exit 1; }
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

# ---------------------------------------------------------------- checks
grep -qi kali /etc/os-release || die "run this on Kali Linux"
case "$WORK/" in "$REPO"/*) die "build dir must be outside the git repo ($WORK)";; esac
for c in git make sha256sum; do command -v "$c" >/dev/null || die "missing $c"; done
command -v lb >/dev/null || die "missing live-build: sudo apt install -y git live-build cdebootstrap curl"
mkdir -p "$WORK"
FREE_GB=$(df -Pk "$WORK" | awk 'NR==2 {print int($4/1024/1024)}')
[ "$FREE_GB" -ge 40 ] || die "need at least 40 GB free in $WORK (have ${FREE_GB} GB)"

# ---------------------------------------------------------------- kali-live checkout (pinned)
if [ ! -d "$KL/.git" ]; then
  say "cloning kali-live"
  git clone https://gitlab.com/kalilinux/build-scripts/kali-live.git "$KL"
fi
PIN="$(grep -v '^#' "$REPO/iso/kali-live.pin" | grep -E '^[0-9a-f]{7,40}$' | head -1 || true)"
git -C "$KL" reset -q --hard
git -C "$KL" clean -fdq kali-config            # drop anything staged by a previous run
if [ -n "$PIN" ]; then
  git -C "$KL" checkout -q "$PIN"
else
  PIN="$(git -C "$KL" rev-parse HEAD)"
  echo "$PIN" >> "$REPO/iso/kali-live.pin"
  echo "recorded kali-live commit $PIN in iso/kali-live.pin (commit that file)"
fi

# ---------------------------------------------------------------- package list
VDIR="$KL/kali-config/variant-$VARIANT"
[ -d "$VDIR" ] || die "variant '$VARIANT' not found. Available: $(ls "$KL/kali-config" | grep '^variant-' | tr '\n' ' ')"
LIST="$VDIR/package-lists/kali.list.chroot"
[ -f "$LIST" ] || die "no package list at $LIST"
if grep -qE '^kali-linux-(default|large|everything|headless|top10|core)$' "$LIST"; then
  sed -i -E "s/^kali-linux-(default|large|everything|headless|top10|core)$/$TOOLS/" "$LIST"
else
  echo "$TOOLS" >> "$LIST"
fi

if [ "$SMOKE" -eq 0 ]; then
  say "staging Kavix into the ISO tree"
  grep -vE '^\s*(#|$)' "$REPO/iso/package-list.txt" >> "$LIST"
  INC="$KL/kali-config/common/includes.chroot"
  mkdir -p "$INC"
  make -C "$REPO" install DESTDIR="$INC" >/dev/null
  install -D -m 0644 "$REPO/packaging/branding/kavix-wallpaper.png" "$INC/usr/share/backgrounds/kavix/kavix-wallpaper.png"
  install -D -m 0644 "$REPO/packaging/branding/motd" "$INC/etc/motd"
  VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$REPO/src/kavix/__init__.py")"
  GIT="$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  cat > "$INC/etc/kavix-release" <<EOF
NAME="Kavix Linux"
VERSION="$VERSION"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
KALI_SNAPSHOT="$DIST"
KALI_LIVE_COMMIT="$PIN"
GIT_COMMIT="$GIT"
EOF
  # ClamAV signatures baked in, so detection works offline on first boot
  if ls /var/lib/clamav/*.c[lv]d >/dev/null 2>&1; then
    mkdir -p "$INC/var/lib/clamav"
    cp /var/lib/clamav/*.c[lv]d "$INC/var/lib/clamav/"
    echo "ClamAV databases copied: $(ls /var/lib/clamav/*.c[lv]d | xargs -n1 basename | tr '\n' ' ')"
    echo "CLAMAV_DB_DATE=\"$(date -r "$(ls -t /var/lib/clamav/daily.c[lv]d | head -1)" +%Y-%m-%d)\"" >> "$INC/etc/kavix-release"
  else
    echo "WARNING: no ClamAV databases in /var/lib/clamav — run 'sudo freshclam' first (hash engine still works offline)"
  fi
  # hook: match the layout and suffix this kali-live checkout uses
  HOOKDIR=""
  for d in "$KL/kali-config/common/hooks/live" "$KL/kali-config/common/hooks/normal" "$KL/kali-config/common/hooks"; do
    [ -d "$d" ] && { HOOKDIR="$d"; break; }
  done
  [ -n "$HOOKDIR" ] || { HOOKDIR="$KL/kali-config/common/hooks/live"; mkdir -p "$HOOKDIR"; }
  SUFFIX=".chroot"
  ls "$HOOKDIR"/*.hook.chroot >/dev/null 2>&1 && SUFFIX=".hook.chroot"
  install -m 0755 "$REPO/iso/hooks/kavix.chroot" "$HOOKDIR/9990-kavix$SUFFIX"
  echo "hook: $HOOKDIR/9990-kavix$SUFFIX"
fi

# ---------------------------------------------------------------- build
LOG="$WORK/build-$( [ "$SMOKE" -eq 1 ] && echo smoke || echo kavix )-$(date +%Y%m%d-%H%M).log"
say "building ($([ "$SMOKE" -eq 1 ] && echo 'plain Kali smoke test' || echo 'Kavix')) — variant $VARIANT, $DIST, tools $TOOLS"
echo "log: $LOG   (this takes a while; the first build downloads a few GB)"
cd "$KL"
./build.sh --verbose --variant "$VARIANT" --distribution "$DIST" 2>&1 | tee "$LOG"

ISO="$(ls -t "$KL"/images/*.iso 2>/dev/null | head -1 || true)"
[ -n "$ISO" ] || die "no ISO produced — check $LOG"
if [ "$SMOKE" -eq 0 ]; then
  NEW="$(dirname "$ISO")/kavix-linux-${VERSION}-amd64.iso"
  mv "$ISO" "$NEW"
  ISO="$NEW"
fi
( cd "$(dirname "$ISO")" && sha256sum "$(basename "$ISO")" > "$(basename "$ISO").sha256" )
say "done"
ls -lh "$ISO" "$ISO.sha256"
echo "Write it to a USB stick with balenaEtcher or Rufus (DD mode), or boot it in a new VMware VM (5 GB RAM)."
