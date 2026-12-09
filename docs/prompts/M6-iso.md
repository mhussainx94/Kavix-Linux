# M6 — Kavix ISO with Kali live-build

Two phases. **Phase A** runs on Day 0 to prove the slow, network-heavy pipeline early. **Phase B** runs after the Day 3 code freeze.
Building happens in `~/kavix-build/` (native Linux disk, outside the repo). Everything needed to reproduce it lives in the repo under `iso/`. Running this prompt is the user's go-ahead to create and modify `~/kavix-build/`; anything needing root is still printed for the user to run.

## Read first
ARCHITECTURE §12, §16. CLAUDE.md rules 7, 9, 10.

---

## Phase A — pipeline smoke build (no Kavix yet)

1. Check: `df -h ~` (need ≥ 40 GB free), RAM, that this is Kali. Host packages (user runs): `sudo apt install -y git live-build cdebootstrap curl`.
2. `git clone https://gitlab.com/kalilinux/build-scripts/kali-live.git ~/kavix-build/kali-live`. Write the commit hash into the repo file `iso/kali-live.pin`.
3. Inspect and report (don't guess): `./build.sh --help`; `ls kali-config/`; which directory `variant-default` points to; the variant's `package-lists/kali.list.chroot`; the hooks directory layout and existing hook file names/suffixes; where `includes.chroot` lives; whether `build.sh` must run as root or calls sudo itself.
4. Trim the variant package list in the clone: replace the large tools metapackage (`kali-linux-default` or similar) with `kali-linux-core` + `kali-linux-top10` if the user's bandwidth is good, else `kali-linux-core` plus `nmap` and `wireshark`. Keep the desktop metapackage. Save the exact list the repo will apply as `iso/package-list.base.txt`.
5. Give the user the exact command to run, detached and logged, against the frozen snapshot (not rolling):
   `cd ~/kavix-build/kali-live && nohup <sudo if needed> ./build.sh --verbose --distribution kali-last-snapshot > ~/kavix-build/phaseA.log 2>&1 &`
   plus how to watch it (`tail -f`), how long to expect, and how to resume if interrupted (`--no-clean` / cache behaviour as per `--help`).
6. When it finishes: ISO path, size, build time, `sha256sum` → `docs/results/iso-phaseA.txt`.

**Gate A:** ISO exists; it boots to the Kali desktop in a new VMware VM (user confirms). Report and stop.

---

## Phase B — Kavix ISO

### Repo work (do this first, commit before building)
- `iso/package-list.txt`: Kavix runtime packages — `clamav clamav-daemon clamav-freshclam clamdscan python3 libnotify-bin strace sqlite3 util-linux procps x11-utils` (verify each with `apt-cache policy`; drop or replace any that don't exist and say so).
- `iso/hooks/kavix.chroot` (`#!/bin/sh`, `set -eu`): `/usr/lib/kavix/postinst.sh --chroot`. Name and place it to match the hooks layout found in Phase A step 3.
- Branding (original assets only): `scripts/make_wallpaper.py` (PIL if available, else ImageMagick) → dark background, subtle grid, "KAVIX LINUX" + tagline; `packaging/branding/motd`; `/etc/kavix-release` generated at stage time with NAME, VERSION, BUILD_DATE, KALI_SNAPSHOT, GIT_COMMIT. Find where the default XFCE wallpaper comes from on this Kali (`xfconf-query -c xfce4-desktop -lv | grep -i image`, `ls -l /usr/share/backgrounds/`) and override that target via `includes.chroot` — do not edit package-owned config by other means. Do not change `/etc/os-release`.
- `iso/build-iso.sh` (idempotent, `set -euo pipefail`, refuses to run inside the git repo): checkout the pinned kali-live commit → reset the variant package list to `package-list.base.txt` + append `package-list.txt` → `make install DESTDIR=<kali-live>/kali-config/common/includes.chroot` → copy branding + `/etc/kavix-release` → install the hook → copy ClamAV databases (`/var/lib/clamav/*.cvd` / `*.cld`, after the user ran `sudo freshclam`) into `includes.chroot/var/lib/clamav/` and record their dates → print the build command → after build: `sha256sum` file next to the ISO.
- Confirm `.gitignore` excludes ISOs, CVD/CLD files and `~/kavix-build`.

### Build
- Re-run the full test suite and the PLAN acceptance checklist on the dev VM first. Do not build if it fails.
- Give the user the build command (same flags as Phase A), logged to `~/kavix-build/phaseB.log`.

### Validate (user boots a fresh VMware VM, 5 GB RAM, from the ISO; no shared folders)
- Run the acceptance checklist from `docs/PLAN.md` inside the live system; save outputs into `docs/results/iso-acceptance.md` (the user can paste them back to you).
- Specifically confirm: `systemctl is-enabled kavixd clamav-daemon`; kavixd active; clamd ready after load; EICAR → notification; menu entries + wallpaper; `cat /etc/kavix-release`; `kavix audit` score; nothing references the build host or repo.
- If a Kali service policy leaves a unit disabled, fix it in `postinst.sh`, rebuild only if time allows, otherwise document the one-line manual workaround.

**Gate B:** Kavix ISO boots and passes the checklist; checksum recorded; build reproducible from `iso/build-iso.sh` + `iso/kali-live.pin`.

Optional, only if Gate B is green and time remains: rename the live boot menu entry to "Kavix Linux (live)" if the bootloader config in `kali-config` makes that a one-line, text-only change; `dpkg-deb --build` a `kavix_<version>_all.deb` from the same staged tree.

Suggested commit: `build(iso): reproducible Kavix live-build pipeline, hook, branding`.
