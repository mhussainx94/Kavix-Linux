# M2 — kavixd daemon, Unix-socket IPC, inotify watcher, desktop notifications, systemd, install

## Goal (this is the MVP milestone)
Drop the EICAR file into `~/Downloads` → within ~3 s a desktop notification appears and `kavix events` shows it — with kavixd running under systemd as an unprivileged, sandboxed, multi-threaded service.

## Read first
ARCHITECTURE §3–§6, §7.2, §8, §9 (thread-level SCHED_IDLE), §11–§13, §15.

## Scope
In: `ipc.py`, `watcher.py`, `sdnotify.py`, `daemon.py`, `notifier.py`, CLI `status`, `events`, `quarantine EVENT_ID`, scan reporting; packaging (unit, autostart, menu entries, icon, config, launchers); `Makefile install/uninstall/postinst`; `packaging/postinst.sh`, `packaging/prerm.sh`.
Out: sentinel logic (thread skeleton with heartbeat only), deadlock monitor (skeleton only), audit, TUI.

## Design requirements
- **ipc.py**: `Server` (AF_UNIX stream, socket file 0666, thread-per-client capped at 16, JSON-lines framing, 64 KiB max line, 5 s idle timeout except subscribers, `SO_PEERCRED` → `(pid, uid, gid)` passed to handlers) and `Client` (`request(op, args, timeout)`, `subscribe(min_severity)` generator). Ops per ARCHITECTURE §6, plus `events.get {id}`. `action.report` only when peer uid == 0; reject otherwise with `forbidden`.
- **watcher.py**: inotify through `ctypes` (`inotify_init1(IN_NONBLOCK|IN_CLOEXEC)`, `inotify_add_watch`, read with `select` 1 s timeout, unpack `struct inotify_event` = `iIII` + name). Mask `IN_CLOSE_WRITE|IN_MOVED_TO`. Handle `IN_Q_OVERFLOW` (warn) and `IN_IGNORED` (re-add on next glob refresh). Glob refresh every 30 s. Ignore suffixes, size cap, 2 s debounce per path.
- **sdnotify.py**: send `READY=1`, `WATCHDOG=1`, `STOPPING=1`, `STATUS=…` datagrams to `$NOTIFY_SOCKET` (leading `@` → abstract namespace). No-op when unset.
- **daemon.py**: threads exactly as ARCHITECTURE §8.1. Each thread sets its kernel thread name with `prctl(PR_SET_NAME)` via ctypes (≤15 chars: `kx-ipc`, `kx-watch`, `kx-scan-1`, `kx-sentinel`, `kx-deadlock`, `kx-db`) so it shows in `/proc/PID/task/*/comm`. Scan workers switch themselves to `SCHED_IDLE` on start (log if it fails, keep running). Heartbeats dict; `main` sends `WATCHDOG=1` every 10 s only if all heartbeats are fresh. SIGTERM → `STOPPING=1`, stop event, sentinel values into queues, join with timeout, exit 0 within 5 s. SIGHUP → reload config (watch dirs, notify threshold) and log it. `READY=1` only after the socket is bound and threads run. db-writer: sole SQLite writer, publishes to subscribers after commit, hourly retention purge. Events for watcher hits: `threat.detected` (K-SCAN-001, severity high) or `scan.result` for clean files (severity info; don't notify). `system.start/stop` events.
- clamd health: cached 5 s; `loading` for the first 120 s of daemon uptime when unreachable, then `unavailable`. Hash engine keeps working either way.
- **notifier.py** (`kavix-notify`): connect + `events.subscribe`; reconnect with backoff (1→30 s); for events ≥ `notify.min_severity`: `notify-send --app-name=Kavix --icon=kavix --urgency=critical|normal TITLE BODY` (argument list). Body for threats includes the hint `sudo kavix quarantine <id>`. Rate limit: at most one popup per 2 s; coalesce extras into "+N more events". No display/D-Bus → print to stderr and keep running.
- **CLI**: `status` (banner + daemon pid/uptime + thread table with TID/policy/heartbeat age + clamd state/version/DB date + watched dirs + queue depths + 24 h counts); `events [--follow] [--severity] [--limit] [--json]`; `scan` now reports results with `scan.report`; `quarantine` accepts an EVENT_ID (looks up the target via `events.get`) or a PATH and reports `action.quarantine`; exit 4 for daemon-only commands when the daemon is down.
- **Packaging** (paths exactly as ARCHITECTURE §12): launchers `bin/kavix`, `bin/kavixd`, `bin/kavix-notify` with `#!/usr/bin/python3 -I`; `packaging/systemd/kavixd.service` = ARCHITECTURE §13; `packaging/xdg/kavix-notify.desktop` (autostart), `kavix-center.desktop` (Terminal=true, runs `kavix status` and waits for Enter — becomes `kavix top` in M5), `kavix-scan-downloads.desktop`; `packaging/etc/kavix.toml` = ARCHITECTURE §15; an **original** `packaging/icons/kavix.svg` (shield + K, no third-party marks).
- **Makefile**: `install` / `uninstall` honour `DESTDIR` and install nothing outside ARCHITECTURE §12; never overwrite an existing `/etc/kavix/kavix.toml` when `DESTDIR` is empty (install `kavix.toml.new` instead). `postinst` runs `packaging/postinst.sh`.
- **postinst.sh** (idempotent, `set -eu`, flag `--chroot` = no daemon-reload/start): create system group+user `kavix` (no home, nologin); dirs and modes per §12; vault root:root 0700; `ConcurrentDatabaseReload no` in clamd.conf (idempotent edit, only if the file exists); `chown clamav:clamav /var/lib/clamav/*` if present; SUID/SGID baseline to `/usr/share/kavix/suid-baseline.txt` if missing (or `--refresh-baseline`); `systemctl enable kavixd.service clamav-daemon.service`; outside chroot: `daemon-reload` + `restart kavixd`. `prerm.sh`: stop/disable; data kept unless `--purge`.

## Tests
Unit: JSON-lines framing (oversize line rejected), op dispatch + `forbidden` for non-root `action.report` (fake peer creds), inotify event unpacking from bytes, sdnotify address handling, debounce logic.
Integration: run the daemon in the foreground as the current user with the dev config (`scripts/kxd --config dev/kavix-dev.toml`): ping/status/subscribe work; writing EICAR into `dev/watch/` yields a `threat.detected` event within 5 s; SIGTERM exits within 5 s.

## Gate — needs the user to run sudo steps; print them first
- [ ] `make lint && make test && make test-kali` pass
- [ ] `sudo make install && sudo make postinst`; `systemctl status kavixd --no-pager` active; `journalctl -u kavixd -b --no-pager | tail -20` clean
- [ ] `kavix status` shows all threads; `ps -L -o tid,cls,comm -p $(systemctl show -p MainPID --value kavixd)` shows `IDL` for `kx-scan-*`
- [ ] Log out/in (or start `kavix-notify &`), `kavix eicar` → popup within ~3 s → `kavix events --limit 3` shows it → `sudo kavix quarantine <id>` works
- [ ] `sudo systemctl reload kavixd` logs a reload; `sudo systemctl restart kavixd` stops within 5 s
- [ ] `systemd-analyze security kavixd --no-pager | tail -1` — record the score in `docs/results/systemd-security.txt`. Then try `SystemCallFilter=@system-service` and `MemoryDenyWriteExecute=yes` one at a time; keep each only if the gate still passes; record before/after scores

Stop after the report. Suggested commit: `feat(daemon): kavixd with IPC, inotify watcher, notifier, hardened systemd unit`.
