# M1 — Detection engines, threaded scanner, EICAR, quarantine vault

## Goal
`kavix scan` detects the EICAR test file through **two independent engines** (SHA-256 list and clamd via fd passing), scales with threads, and an admin can move a detection into a root-only vault and restore it.

## Read first
ARCHITECTURE §5 (input safety, vault), §7.1, §8.4, §11 (event types), §14 (scan, eicar, quarantine, restore, vault), §15.

## Scope
In: `scanner.py`, `engines/{__init__,hashsig,clamd,clamscan}.py`, `quarantine.py`, `events.py` (Event dataclass + SQLite `EventStore` with schema, insert, query, retention — the daemon will own it in M2), CLI commands `scan`, `eicar`, `quarantine PATH`, `restore`, `vault`, `packaging/signatures/sha256.txt`.
Out: daemon, IPC (stub a `report_to_daemon()` that returns False if the socket is absent and prints a dim "not logged: daemon not running"), watcher, processes.

## Design requirements
- **Safe open** (one helper used everywhere): `os.open(path, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)` → `os.fstat` → require `S_ISREG` → clear `O_NONBLOCK`. Return a typed skip reason for symlink/FIFO/device/socket/too-large/permission.
- **Engines** share one interface: `scan_fd(fd, display_path) -> EngineVerdict`. Engines must not depend on the fd offset (use `os.pread`, or `lseek(fd, 0)` before handing the fd on).
  - `hash`: stream SHA-256 in 1 MiB chunks; blocklist file format `<sha256>  <name>`, `#` comments. Generate the EICAR entry by computing the hash of the file `kavix eicar` writes — do not paste a hash from memory.
  - `clamd`: socket path from `LocalSocket` in clamd.conf. New connection per file: send `zFILDES\0`, then `socket.send_fds(sock, [b"\0"], [fd])`, read until `\0`, parse `FOUND` / `OK` / `ERROR` by suffix (signature = text between the last `": "` and ` FOUND`). Health: `zPING` → `PONG`, `zVERSION`. Timeouts: 2 s connect, 60 s scan. Verify the exact reply format against the real clamd and put real replies into unit-test fixtures.
  - `clamscan`: fallback only when clamd is unavailable and `clamscan_fallback = true`. `subprocess.run(["clamscan","--no-summary","--stdout","--",path], timeout=300)`; exit 0 clean / 1 found / 2 error. Print a one-time warning that it is slow.
  - Verdict merge per ARCHITECTURE §7.1.
- **Scanner**: walker thread (iterative `os.scandir`, never follow symlinks, stay on the start device unless `--cross-fs`, skip `/proc /sys /dev /run`) → `queue.Queue(maxsize=256)` → N worker threads → results queue → main thread aggregates. `--threads N` (default `min(4, os.cpu_count())`). Ctrl-C sets a stop `Event`, workers drain and exit, CLI exits 130 with a partial summary. Live progress line on a TTY; final summary table; threats highlighted. `--json` prints machine-readable results. Exit code 1 if any threat.
- **EICAR**: `kavix eicar [DIR]` (default `~/Downloads`, created if missing) writes `eicar-test.com` from two string halves joined at runtime. No repo file may contain the full test string. Print that it's a harmless industry test file.
- **Vault** (`quarantine.py`, functions take a `vault_dir` so tests can use a temp dir; the CLI enforces `euid == 0`, else exit 3 "re-run with sudo"):
  - quarantine: re-scan the file to show why → typed confirmation (`quarantine`) unless `--yes` → copy into vault with `O_EXCL`, `fsync`, rename to `<qid>.bin`, `chmod 0000`, write `<qid>.json` (0600: qid, sha256, original path, uid, gid, mode, size, detections, timestamp, actor uid) → only then unlink the original. Roll back on any error. Works across filesystems (`/tmp` is often tmpfs). Vault dir created as root:root 0700 if missing.
  - restore QID: confirm, refuse if the original path exists (offer `--to PATH`), restore owner and mode with setuid/setgid/sticky bits stripped, remove vault entries.
  - vault: table of qid, original path, size, detection, date.
- `EventStore`: schema exactly as ARCHITECTURE §11, WAL, parameterised SQL, `schema_version` in `meta`, `purge_older_than(days)`.

## Tests
Unit: safe-open rejects symlink, FIFO (must not hang), directory; hash engine hit/miss; clamd reply parser with real reply fixtures; verdict merge; walker skips symlinks and other devices; scanner with a fake engine returns every file for N = 1 and 4 and stops cleanly when the stop event is set; quarantine → restore round trip in a temp vault (mode 0000 checked, original removed, restored mode without setuid); EventStore insert/query/purge.
Integration (`KAVIX_INTEGRATION=1`): clamd engine detects EICAR through fd passing on a file mode 0600 owned by the current user (proves clamd never opened the path itself).

## Gate (paste real output)
- [ ] `make lint && make test` and `make test-kali` pass
- [ ] `scripts/kx eicar /tmp/kt && scripts/kx scan /tmp/kt` → infected, detections from **hash and clamd**, exit code 1
- [ ] `scripts/kx scan /usr/share/doc --threads 1` and `--threads 4` both complete; print both durations
- [ ] `scripts/kx scan /tmp/kt --engine clamscan` works (slow is fine)
- [ ] `sudo scripts/kx quarantine /tmp/kt/eicar-test.com` → file gone, `ls /var/lib/kavix-quarantine` as normal user → Permission denied, `sudo scripts/kx vault` lists it, `sudo scripts/kx restore <qid>` brings it back
- [ ] `grep -rn "EICAR-STANDARD" src tests packaging` returns nothing

Stop after the report. Suggested commit: `feat(scanner): hash + clamd fd-passing engines, threaded scanner, quarantine vault`.
