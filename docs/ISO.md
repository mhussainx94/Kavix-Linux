# Building and testing the Kavix Linux ISO

`iso/build-iso.sh` builds a bootable live ISO with Kali's official `kali-live` (live-build) scripts and stages Kavix into it.
**Build only on the Kali VM.** Never build in WSL: the script refuses to run on anything that is not Kali, and live-build needs root inside a real Linux system.

## No space for the ISO? Use the .deb

The ISO build needs at least 40 GB free. Without that much space, install Kavix on an existing Kali system as a normal Debian package (about 50 KB to download, about 400 KB installed). It installs the same files as `make install`, and dpkg tracks them, so `apt remove` removes them cleanly.

```bash
# build it (no root needed; works in WSL or on Kali)
make deb                                   # -> dist/kavix_<version>_all.deb
dpkg-deb -I dist/kavix_*_all.deb           # control info
dpkg-deb -c dist/kavix_*_all.deb           # file list

# install on Kali (apt also pulls in python3, clamav, clamav-daemon, clamav-freshclam, libnotify-bin)
sudo apt install ./dist/kavix_*_all.deb
kavix status

# remove (keeps /etc/kavix, /var/lib/kavix and the vault) / purge (also drops /etc/kavix and /var/lib/kavix)
sudo apt remove kavix
sudo apt purge kavix
```

What the package does:
- Its `postinst` runs `/usr/lib/kavix/postinst.sh`. That script is safe to run twice, because the `kavix` user and group are created only if missing. It enables and starts `kavixd`, or only enables it when systemd isn't running, for example in a chroot.
- Its `prerm` runs `prerm.sh` on removal. On an upgrade it only stops the daemon.
- Everything it ships under `/etc` is a conffile, so upgrades keep your settings.
- The quarantine vault `/var/lib/kavix-quarantine` is never deleted, not even by a purge.

## 1. What the script does

1. Checks that it is on Kali, that `git make sha256sum lb` exist, and that the build directory has **at least 40 GB free**. The build directory is `~/kavix-build` by default and must be outside the repo.
2. Clones `https://gitlab.com/kalilinux/build-scripts/kali-live.git` into `~/kavix-build/kali-live` and checks out the commit in `iso/kali-live.pin`. If the pin file is empty, it **appends the commit it used to `iso/kali-live.pin`**. Commit that change so later builds are reproducible.
3. Sets the tools metapackage in the variant's package list (default `kali-linux-core`).
4. In the Kavix build (not `--smoke`) it also:
   - appends `iso/package-list.txt` (ClamAV, libnotify and the other runtime dependencies)
   - runs `make install DESTDIR=…/includes.chroot`, so no files are installed on your VM
   - adds the wallpaper, motd and `/etc/kavix-release`
   - copies the ClamAV databases from `/var/lib/clamav`, so detection works offline on first boot
   - installs the `iso/hooks/kavix.chroot` hook, which runs `postinst.sh --chroot` and applies the branding
5. Runs `./build.sh --verbose --variant xfce --distribution kali-last-snapshot` and logs to `~/kavix-build/build-*.log`. `build.sh` asks for sudo itself.
6. Renames the ISO to `kavix-linux-<version>-amd64.iso` and writes a `.sha256` file next to it in `~/kavix-build/kali-live/images/`.

Environment overrides: `KAVIX_BUILD_DIR`, `VARIANT` (default `xfce`), `DIST` (default `kali-last-snapshot`), `TOOLS_META` (default `kali-linux-core`).

## 2. Requirements (Kali VM)

| Resource | Needed | Notes |
|---|---|---|
| Free disk in `~/kavix-build` | **≥ 40 GB** (enforced) | chroot, package cache, squashfs and the ISO. Grow the VM disk first if needed. |
| RAM | 4 GB minimum, 8 GB recommended | squashfs compression is memory- and CPU-hungry |
| CPU | 2+ vCPUs | more cores make squashfs compression faster |
| Network | several GB of downloads on the first build | later builds reuse the package cache |
| Time (estimate) | smoke build ~1–3 h, Kavix build ~1–3 h | depends mostly on bandwidth and disk speed. Run it overnight the first time. |
| Result size (estimate) | ~3–4.5 GB ISO | with `xfce` + `kali-linux-core` |

## 3. Exact steps on Kali

```bash
# 0. up-to-date tools and signatures (one time)
sudo apt update
sudo apt install -y git live-build cdebootstrap curl
sudo freshclam                                   # so fresh ClamAV DBs get baked into the ISO
df -h ~                                          # confirm ≥ 40 GB free

# 1. latest code
cd ~/Kavix-Linux && git pull && make test

# 2. smoke test: a plain Kali ISO, proves live-build works on this VM
iso/build-iso.sh --smoke

# 3. the Kavix ISO
iso/build-iso.sh

# 4. verify and record
cd ~/kavix-build/kali-live/images
sha256sum -c kavix-linux-*-amd64.iso.sha256
ls -lh
cd ~/Kavix-Linux && git status                   # commit iso/kali-live.pin if it changed (never the ISO)
```

To keep a build running if your SSH or terminal disconnects, run it inside `tmux` or `screen`. To watch progress from another terminal, use `tail -f ~/kavix-build/build-*.log`.

## 4. Testing the ISO in a new VM

1. Copy the ISO to the host. Use a shared folder or `scp`, not git.
2. In VMware, create a new VM: *Linux → Debian 12 64-bit*, **5 GB RAM**, 2 vCPUs, 25 GB disk, with the ISO as the CD/DVD and *Connect at power on* checked.
3. Boot and choose **Live system (amd64)**. The default live login is `kali` / `kali`.
4. Wait about 5 minutes for clamd to load its signatures, then check:
   ```bash
   cat /etc/kavix-release                 # version, build date, git commit, ClamAV DB date
   systemctl status kavixd --no-pager     # active (running)
   kavix status                           # engines: hash + clamd
   kavix eicar ~/Downloads && sleep 3 && kavix events --limit 5   # K-SCAN-001 + desktop pop-up with the Kavix icon
   systemd-analyze security kavixd | tail -1
   kavix audit
   ```
5. Optionally run through `docs/DEMO.md` end to end in the live system.

## 5. Writing it to a USB stick (8 GB or larger; this erases the stick)

- **Windows:** use Rufus. Select the ISO, and when Rufus asks, choose **DD Image mode**. balenaEtcher also works.
- **Linux:** identify the stick carefully first. Writing to the wrong device destroys it.
  ```bash
  lsblk -o NAME,SIZE,MODEL,TRAN            # find the USB device, e.g. /dev/sdb (TRAN = usb)
  sudo dd if=kavix-linux-<version>-amd64.iso of=/dev/sdX bs=4M status=progress oflag=sync
  ```
Boot the target machine from USB. If it fails to boot, disable Secure Boot.

## 6. Common errors and fixes

| Symptom | Cause | Fix |
|---|---|---|
| `build-iso: run this on Kali Linux` | running in WSL or on another distro | build on the Kali VM |
| `missing live-build: …` | packages not installed | `sudo apt install -y git live-build cdebootstrap curl` |
| `need at least 40 GB free` | small VM disk | grow the VM disk and partition, or set `KAVIX_BUILD_DIR=/bigdisk/kavix-build` |
| `build dir must be outside the git repo` | `KAVIX_BUILD_DIR` points inside `~/Kavix-Linux` | use a path outside the repo |
| `variant 'xfce' not found` | the pinned kali-live commit has different variants | pick one the message lists: `VARIANT=… iso/build-iso.sh` |
| `E: Unable to locate package …` or 404 during the build | snapshot mirror changed | `sudo apt update` on the VM; try `DIST=kali-rolling iso/build-iso.sh`; check the package name in `iso/package-list.txt` |
| GPG / `Release file … is not valid yet` | VM clock is wrong | `sudo timedatectl set-ntp true`, then rebuild |
| `No space left on device` mid-build | disk filled up | free space; `sudo rm -rf ~/kavix-build/kali-live/{chroot,binary,.build}` before retrying (leave `cache/` to save downloads) |
| build is killed during `mksquashfs` | out of RAM | give the VM 8 GB RAM or add swap |
| `no ISO produced — check …log` | an earlier step failed | search the log: `grep -nE 'E:|error|failed' ~/kavix-build/build-*.log \| tail` |
| `WARNING: no ClamAV databases` | `freshclam` has not run | `sudo freshclam`, then rebuild (the hash engine still works without them) |
| ISO boots but `kavix status` says the daemon is unavailable | the service failed in the live system | `journalctl -u kavixd -b --no-pager \| tail -50` |
| clamd shows `loading` | signatures are still loading | wait about 5 minutes after boot |
| desktop pop-up has a blank icon | icon cache not refreshed | fixed in `postinst.sh` (runs `gtk-update-icon-cache` when available); rebuild the ISO |

Never commit the ISO, its `.sha256` or anything in `~/kavix-build`. Only `iso/kali-live.pin` changes in git.
