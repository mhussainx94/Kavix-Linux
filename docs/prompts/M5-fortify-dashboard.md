# M5 — Fortification (sysctl + audit) and the `kavix top` dashboard

## Goal
Make "fortified" measurable with a hardening drop-in and a posture score, and give the demo a strong visual close with a live terminal dashboard. If time is short, finish Part A and skip Part B.

## Read first
ARCHITECTURE §5, §12, §14 (audit, top). Rule: audit is **read-only**; it never changes the system.

## Part A — Hardening + audit
- `packaging/sysctl/90-kavix-hardening.conf`, one comment per line explaining the risk it reduces. Candidate keys (include a key only if it exists on this kernel; check `/proc/sys/...`): `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.randomize_va_space=2`, `kernel.unprivileged_bpf_disabled=1`, `fs.protected_symlinks=1`, `fs.protected_hardlinks=1`, `fs.protected_fifos=2`, `fs.protected_regular=2`, `fs.suid_dumpable=0`, `net.ipv4.tcp_syncookies=1`, `net.ipv4.conf.all.accept_redirects=0`, `net.ipv4.conf.all.send_redirects=0`, `net.ipv4.conf.all.rp_filter=1`, `net.ipv6.conf.all.accept_redirects=0`. Do **not** change `kernel.yama.ptrace_scope` or anything that breaks normal Kali tool use; note that choice in a comment.
- Install it via `make install`; `postinst.sh` runs `sysctl --system` outside chroot.
- `audit.py` + `kavix audit [--json]`. Each check returns PASS / WARN / FAIL / SKIP (needs root) with a one-line reason and weight:
  - K-AUD-001…009: the sysctls above vs expected, grouped into 9 checks (e.g. all redirect settings = one check, symlink+hardlink protection = one check); list the grouping in the code docstring
  - K-AUD-010: SUID/SGID files not in `/usr/share/kavix/suid-baseline.txt` (walk `/usr /bin /sbin /opt /etc /var` without crossing filesystems) → FAIL lists them
  - K-AUD-011: world-writable directories without the sticky bit under `/etc /usr /var /opt`
  - K-AUD-012: listening TCP/UDP sockets from `/proc/net/{tcp,tcp6,udp,udp6}` with owning process (inode → pid via `/proc/*/fd`); WARN for wildcard binds
  - K-AUD-013: kavixd active, clamd ready, signature DB age < 7 days
  - K-AUD-014: firewall ruleset present (`nft list ruleset`, needs root → SKIP otherwise)
  - K-AUD-015: if sshd is installed, `PermitRootLogin` is not `yes`
  - Score = passed weight / evaluated weight × 100, with a label (e.g. ≥ 85 "Fortified", ≥ 60 "Hardened", else "Exposed"). Coloured table + score banner. Report an `audit.run` event via the daemon (`audit.report` op, any uid).

## Part B — `kavix top` (curses, stdlib)
- Layout for ≥ 100×30 (graceful message if smaller): header (logo, hostname, uptime, load, clamd state + signature age, daemon state); **Threat feed** (last 10 events, colour by severity; fed by a background subscriber thread into a deque); **Suspicious processes** (`sentinel.findings`); **kavixd threads** (TID, name, policy, CPU time); **Deadlock monitor** (OK / cycle summary); footer with keys.
- Keys: `q` quit, `s` scan `~/Downloads` in a background thread with progress, `d` run deadlock check now, `a` show audit score, `r` refresh. Refresh 1 s. Never block the UI thread on the network or disk.
- Works when the daemon is down (shows "daemon unavailable" panels, still shows local `/proc` data).
- Update `kavix-center.desktop` to launch `kavix top`.

## Tests
Unit: sysctl comparison logic with a fake `/proc/sys` root, SUID diff, `/proc/net/tcp` hex parsing (address/port/state) with the fixture, score maths. TUI: a smoke test that renders one frame into a curses-free model (separate layout/data functions from drawing).

## Gate (paste real output)
- [ ] `make lint && make test` pass; reinstall; `sudo sysctl --system`; `sysctl kernel.dmesg_restrict` → 1
- [ ] `kavix audit` and `sudo kavix audit` (score + table)
- [ ] `kavix top` runs for 30 s while you drop an EICAR file and run `fake_miner.sh` — both appear (describe what you saw; the user will screenshot)

Stop after the report. Suggested commit: `feat(fortify): sysctl hardening, posture audit, curses dashboard`.
