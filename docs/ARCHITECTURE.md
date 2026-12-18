# Kavix Linux — System Architecture v2

> **Status:** v2, supersedes the v1 "Kavix Linux Claude Code Development Specification" (.docx) wherever they differ.
> **Course:** Operating Systems (CS 330) — Project-Based Learning
> **One-line pitch:** *A Kali-derived Linux distribution whose built-in security daemon is itself a working demonstration of the operating-system concepts it relies on — processes, threads, IPC, CPU scheduling and deadlock handling — applied to malware detection.*

---

## 1. What changed from v1 and why

v1 was a correct but thin wrapper (ClamAV + psutil + a protected folder). It would demo, but an OS examiner would see "a Python script that calls an antivirus". v2 keeps every v1 safety rule and makes each syllabus chapter visible in the running system.

| Area | v1 | v2 | Why |
|---|---|---|---|
| Process info | psutil | **Direct `/proc` parsing** (`procfs.py`) | Shows the kernel's process table (PCB fields) instead of hiding it behind a library. Zero pip dependencies. |
| Scanning | `clamscan` per request | **`clamd` over a Unix socket with file-descriptor passing (SCM_RIGHTS)**, `clamscan` fallback, plus an offline **SHA-256 engine** | `clamscan` reloads the whole signature DB on every call (slow, RAM spikes). fd-passing is real IPC and keeps clamd unprivileged. Hash engine guarantees an offline demo. |
| Concurrency | none | **Producer–consumer thread pool** (bounded buffer) in scanner and daemon | Threads chapter, measurable speedup. |
| Real-time | excluded | **inotify watcher** on Downloads, `/tmp`, `/var/tmp`, `/dev/shm` (non-recursive) | The "wow" moment: drop a test file → popup in ~1 s. Honest scope: watched folders only. |
| Service privilege | `User=kavix` (could not read other users' files or send notifications) | **`User=kavix` + two Linux capabilities + systemd sandbox**, notifications via a **per-user agent** | v1 service could not reach the user's desktop session (D-Bus) nor read `/proc/PID/exe`. v2 fixes both with least privilege. |
| Scheduling | none | **Per-thread SCHED_IDLE scan workers**, cgroup CPU weight, scheduling inspector, measured experiment | CPU scheduling chapter, with numbers. |
| Deadlocks | none | **Live deadlock detector** (wait-for graph from `/proc/locks`, DFS cycle detection, victim selection) + daemon designed deadlock-free + systemd watchdog | Deadlock chapter, demonstrated on real processes. |
| "Fortified" | protected folder | Quarantine vault, **sysctl hardening drop-in**, `kavix audit` posture score, SUID baseline diff, `systemd-analyze security` score | The project title promises fortification; v2 delivers measurable hardening. |
| Process actions | kill by PID | **pidfd-based** termination (no PID-reuse race), guardrails, typed confirmation | Correctness detail examiners love. |
| Packaging | install.sh + separate ISO copy | **One `make install DESTDIR=…`** used for both the dev VM and the ISO tree | One source of truth; no drift between VM and ISO. |
| Dev loop | edit on Windows, test in Kali | **Run Claude Code inside the Kali VM** | Claude Code can run the Linux tests itself; removes the push/pull loop. |

Still **out of scope** (unchanged): new kernel or kernel modules, own AV engine/signature DB, ML detection, eBPF, web dashboard, automatic deletion or killing, any claim of complete/real-time protection, live malware.

---

## 2. Syllabus mapping (the presentation backbone)

| Chapter | Where it lives in Kavix | Live evidence |
|---|---|---|
| **OS introduction & structure** | User-space daemon on a monolithic kernel; talks to it only through system calls and pseudo-filesystems (`/proc`, inotify, signals); systemd (PID 1) as service manager | `strace -c -f kavix scan ~/Downloads` syscall table; `systemctl status kavixd`; layered diagram |
| **Processes** | `procfs.py` reads PCB fields (state R/S/D/Z/T, ppid, utime/stime, nice, threads); process tree; zombie/orphan detection; fork/exec in clamscan fallback; signals + pidfd in `terminate` | `kavix ps --tree`, `kavix inspect PID`, `demos/zombie_demo.py`, `demos/fake_miner.sh` |
| **Inter-process communication** | Unix domain socket CLI↔daemon (JSON lines, `SO_PEERCRED` auth); fd passing (SCM_RIGHTS) daemon↔clamd; signals (SIGTERM/SIGHUP); sd_notify datagrams to systemd; D-Bus desktop notifications | `ss -xp \| grep kavix`, notification popup, `kill -HUP` reload |
| **Threads** | kavixd is multi-threaded (ipc, db-writer, watcher, N scan workers, sentinel, deadlock monitor); bounded-buffer producer–consumer; GIL discussion | `kavix ps --threads $(systemctl show -p MainPID --value kavixd)`; `kavix bench threads` speedup table |
| **CPU scheduling** | Scan workers switch themselves to SCHED_IDLE per thread; service Nice + cgroup CPUWeight; `kavix sched` shows policy, nice, priority, affinity, context switches; kernel fair class is EEVDF (Linux ≥ 6.6) | `kavix sched PID`; `kavix bench sched` foreground-slowdown experiment |
| **Deadlocks** | `kavix deadlock` builds a wait-for graph from `/proc/locks`, detects cycles (DFS), checks the four Coffman conditions, suggests a victim; prevention by lock ordering; daemon avoids deadlock by design; watchdog recovery | `demos/deadlock_demo.py` (deadlock vs `--ordered`) |
| *Bonus: memory / file systems* | ASLR check, cgroup `MemoryMax`, VmRSS in inspect; permission bits, inodes, SUID baseline, quarantine vault | `kavix audit`, `ls -l` on vault |

---

## 3. System context

```
 ┌──────────────────────────── USER SPACE ────────────────────────────────────────────┐
 │                                                                                    │
 │  kavix (CLI, runs as the user; sudo only for actions)     kavix-notify (per-user   │
 │  scan · ps · inspect · sched · deadlock · audit · top      XDG autostart agent)    │
 │  sudo: terminate · quarantine · restore                    subscribes → notify-send │
 │        │  JSON lines over /run/kavix/kavixd.sock (SO_PEERCRED)        ▲ D-Bus       │
 │        ▼                                                    events   │              │
 │  ┌───────────────── kavixd (systemd, User=kavix, 2 caps) ────────────┴───────────┐  │
 │  │ ipc-server ─┐                                                                │  │
 │  │ watcher (inotify) ──▶ [bounded scan queue] ──▶ scan-worker ×N (SCHED_IDLE) ──┼─▶ clamd
 │  │ sentinel (/proc sampling, indicators) ───────┘                     zFILDES + │  (clamav user,
 │  │ deadlock-monitor (/proc/locks) ─────▶ [event queue] ──▶ db-writer ──▶ SQLite │   SCM_RIGHTS)
 │  │ main: signals, sd_notify READY/WATCHDOG, thread heartbeats                   │  │
 │  └──────────────────────────────────────────────────────────────────────────────┘  │
 └────────────────────────────────────────────────────────────────────────────────────┘
 ═════════════════════════════ system-call boundary ═══════════════════════════════════
   KERNEL: procfs · inotify · signals/pidfd · Unix sockets · cgroups · EEVDF scheduler ·
           file locks (/proc/locks) · VFS permissions & capabilities
```

---

## 4. Components

| Component | Binary | Runs as | Responsibility |
|---|---|---|---|
| CLI | `/usr/bin/kavix` | invoking user (sudo for actions) | All user commands. Does its own scanning with its own permissions; reports results to the daemon for logging. |
| Daemon | `/usr/sbin/kavixd` | `kavix` system user + `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE` | Watching, process sentinel, deadlock monitor, the only writer of the event DB, event pub/sub. **Exposes no privileged operations.** |
| Notifier | `/usr/bin/kavix-notify` | the desktop user | Subscribes to daemon events, shows desktop notifications. Auto-reconnects. |
| Engines | library (`kavix.engines`) | caller's identity | `hash` (SHA-256 list, offline), `clamd` (fd passing), `clamscan` (subprocess fallback). Optional stretch: `yara`. |
| clamd | Debian `clamav-daemon` | `clamav` | Signature matching; never needs to open user files (receives open fds). |

---

## 5. Privilege and security model

**Principle:** detection runs with read-only superpowers; anything destructive runs only in a root-owned CLI process after typed confirmation.

* **kavixd** runs as `kavix` with exactly two ambient capabilities:
  * `CAP_DAC_READ_SEARCH` — open any file read-only for scanning (like any AV).
  * `CAP_SYS_PTRACE` — read `/proc/PID/exe`, `/proc/PID/fd` of other users' processes (including opening a running binary that was deleted from disk).
  * No `CAP_KILL`, no write access outside `/var/lib/kavix` (`ProtectSystem=strict`).
* **clamd** gets an already-open fd (SCM_RIGHTS). Permission was checked when kavixd opened the file; clamd needs no extra rights. This is least privilege through IPC.
* **Socket authorization:** `/run/kavix/kavixd.sock` is mode 0666 but the protocol only offers read/report operations. The daemon reads the peer's `uid/pid` with `SO_PEERCRED` (kernel-supplied, unspoofable) and stores it as `actor_uid` on reported events. No confused-deputy path exists because the daemon never kills, moves or deletes on request.
* **Privileged actions** (`terminate`, `quarantine`, `restore`) run in the CLI under `sudo`, with typed confirmation, guardrails, and are logged.
* **Quarantine vault:** `/var/lib/kavix-quarantine/` root:root 0700; payloads stored as `<qid>.bin` mode 0000, never executable; metadata JSON beside it. Teaching point: root still bypasses DAC (`CAP_DAC_OVERRIDE`) — MAC (AppArmor) is future work.
* **Input safety:** subprocess argument lists only (never `shell=True`); open files with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, then `fstat` the fd and require `S_ISREG` (avoids TOCTOU, FIFOs that block, device files); never follow symlinks during walks; stay on one filesystem by default; skip `/proc`, `/sys`, `/dev`.
* **Launchers** use `#!/usr/bin/python3 -I` (isolated mode: ignores `PYTHON*` env vars, cwd and user site-packages → no module hijacking).
* **Data hygiene:** never log file contents, secrets or environment variables; store paths, hashes and signature names only.

**Honest limitations (say these out loud in the viva):** signature-based detection misses new malware; the watcher covers configured folders only, non-recursively (not kernel on-access like fanotify/`clamonacc`); process indicators are heuristics that flag, never convict; root can tamper with anything.

---

## 6. IPC protocol (CLI/notifier ↔ kavixd)

Transport: `AF_UNIX`, `SOCK_STREAM`, `/run/kavix/kavixd.sock`. Framing: one JSON object per line (UTF-8, `\n`). Max line 64 KiB. Max 16 concurrent clients. Non-subscriber connections time out after 5 s idle.

Request: `{"v":1,"id":7,"op":"status","args":{}}`
Success: `{"v":1,"id":7,"ok":true,"result":{...}}`
Error: `{"v":1,"id":7,"ok":false,"error":{"code":"bad_request","message":"..."}}`

| op | args | result |
|---|---|---|
| `ping` | – | `{"pong":true,"version":"…"}` |
| `status` | – | daemon pid, uptime, threads (name, tid, policy, last heartbeat), clamd state (`ready/loading/unavailable`, version, DB date), watched dirs, queue depths (`queues.scan`, `queues.scan_capacity` = 256, `queues.events`), event counts by severity (24 h) |
| `events.query` | `limit`, `min_severity`, `since_id`, `type` | list of events |
| `events.get` | `id` | one event or `not_found` |
| `events.subscribe` | `min_severity` | ack, then a stream of `{"event":{…}}` lines until disconnect |
| `scan.report` | `results: [ScanResult…]`, `cmdline` | stored event ids (`actor_uid` from SO_PEERCRED) |
| `audit.report` | `{score, label, checks}` | event id |
| `action.report` | `{type, target, outcome, details}` — only accepted when peer uid == 0 | event id |
| `deadlock.check` | – | latest wait-for graph and cycles |
| `sentinel.findings` | – | current process indicators |

---

## 7. Detection design

### 7.1 Engines and verdicts
```python
@dataclass
class Detection: engine: str; signature: str
@dataclass
class ScanResult:
    path: str; status: Literal["clean","infected","error","skipped"]
    detections: list[Detection]; sha256: str | None; size: int | None
    duration_ms: float; errors: list[str]
```
* Engine order: `hash` (always, cheap) → `clamd` (if ready) → `clamscan` (only if clamd unavailable and enabled in config).
* Verdict: `infected` if any engine detects; `error` only if no engine produced a verdict.
* clamd protocol: send `zFILDES\0`, then one dummy byte with the fd as SCM_RIGHTS ancillary data (`socket.send_fds`). Read reply to `\0`; parse `…: <Name> FOUND`, `…: OK`, `…: <msg> ERROR`. Read `LocalSocket` from `/etc/clamav/clamd.conf` (Debian default `/var/run/clamav/clamd.ctl`). `zPING`/`zVERSION` for health. Treat "connection refused / socket missing" as `loading` for the first 120 s after boot, then `unavailable`.
* **FILDES vs. AppArmor (found on Kali):** kavixd's systemd sandboxing (`ProtectSystem`/`ProtectHome`/…) gives it a private mount namespace. A file opened there and passed to clamd via SCM_RIGHTS has a path clamd's AppArmor profile cannot resolve, so clamd refuses it (`apparmor="DENIED" operation="getattr" info="Failed name lookup - disconnected path" profile="/usr/sbin/clamd"`); the CLI, running in the host namespace, is unaffected. We keep the sandbox and fall back: if FILDES yields an error, `scan_fd` retries once with `zINSTREAM\0` — chunks of `struct.pack("!I", len) + data` (≤ 64 KiB, read with `os.pread` from the same fd), then `\0\0\0\0`; reply `stream: <Name> FOUND` / `stream: OK`. Files larger than clamd's `StreamMaxLength` (read from `clamd.conf`, default 25M; postinst sets `100M`) get an error verdict "too large for INSTREAM". kavixd records `res.errors` in event details and logs engine errors at WARNING at most once per minute per engine.
* Test file: EICAR, generated at runtime by `kavix eicar DIR` from two string halves so no source file in the repo contains the full string.

### 7.2 Watcher (inotify via ctypes)
* `inotify_init1(IN_NONBLOCK|IN_CLOEXEC)`; watch `IN_CLOSE_WRITE | IN_MOVED_TO` on each configured dir (non-recursive).
* Default dirs: `/tmp`, `/var/tmp`, `/dev/shm`, `/home/*/Downloads`. Re-evaluate globs every 30 s (Downloads may appear after first login).
* Ignore partial downloads (`*.part`, `*.crdownload`, `*.tmp`), files > `watch_max_bytes` (default 100 MB). Debounce the same path for 2 s.
* Each event → `ScanJob(path, origin="watcher")` into the bounded scan queue.

### 7.3 Process sentinel (flag, never kill)
Samples `/proc` every `sentinel_interval` (default 5 s). Findings are de-duplicated per `(pid, starttime, rule)` with a 10-minute cooldown.

| Rule | Indicator | Severity | Why it matters |
|---|---|---|---|
| `K-PROC-001` | `/proc/PID/exe` ends with ` (deleted)` | high | Fileless/self-deleting malware keeps running after removing its binary |
| `K-PROC-002` | exe located in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user/*` | medium | Classic drop-and-run locations |
| `K-PROC-003` | cmdline looks like a kernel thread (`[name]`) but the process has an exe and ppid ≠ 2 | high | Name masquerading to hide in `ps` |
| `K-PROC-004` | ≥ 80 % of one CPU for ≥ 3 consecutive samples, not in allowlist | medium | Cryptominer heuristic (CPU scheduling tie-in) |
| `K-PROC-005` | ≥ 3 zombie children under one parent (never PID 1, a kernel thread, or a parent named in `[sentinel] zombie_ignore`; the daemon requires 2 consecutive samples) | low | Process-lifecycle bug or fork abuse |

For `K-PROC-001/002/003`, the sentinel also scans the running image by opening `/proc/PID/exe` (works even if the file was deleted) and passing that fd to the engines.

---

## 8. Concurrency design (threads chapter)

### 8.1 kavixd threads
| Thread | Count | Blocks on | Notes |
|---|---|---|---|
| `main` | 1 | `signal.sigtimedwait` / sleep | SIGTERM → graceful stop; SIGHUP → reload config; sends `WATCHDOG=1` only if every heartbeat < 20 s old |
| `ipc-accept` + `ipc-client-*` | 1 + ≤16 | `accept()`, `recv()` | thread-per-client model (bounded) |
| `watcher` | 1 | `select()` on inotify fd (1 s timeout) | producer |
| `scan-worker-k` | N (`scan_workers`, default min(4, cpu_count)) | `scan_queue.get()` | consumer; sets **its own** policy to SCHED_IDLE at start |
| `sentinel` | 1 | sleep | producer of events and exe-scan jobs |
| `deadlock-monitor` | 1 | sleep (10 s) | |
| `db-writer` | 1 | `event_queue.get()` | **only** thread touching SQLite; publishes to subscribers after commit |

Each thread sets its kernel-visible name with `prctl(PR_SET_NAME)` (`kx-ipc`, `kx-watch`, `kx-scan-1…N`, `kx-sentinel`, `kx-deadlock`, `kx-db`) so it is identifiable in `/proc/PID/task/*/comm`, `ps -L` and `top -H`.

### 8.2 Producer–consumer
`scan_queue = queue.Queue(maxsize=256)` is the bounded buffer (internally a mutex + two condition variables — the textbook "empty/full" semaphores). Producers call `put(job, timeout=1)`; on `Full` they drop the job, count it in `stats.dropped`, and emit one rate-limited warning. **A producer never blocks forever.**

### 8.3 Deadlock avoidance inside kavixd (design argument for the viva)
* **Single writer:** only `db-writer` holds the SQLite connection → no lock contention on the DB.
* **Global lock order:** `config_lock` → `subscribers_lock` → `stats_lock`. Code must acquire in this order and never hold a lock while doing I/O (copy under lock, release, then send/write).
* **No hold-and-wait across queues:** a thread never holds a lock while calling `queue.put/get`.
* **Bounded waits:** every blocking call has a timeout so `stopping.is_set()` is observed.
* **Recovery backstop:** if any thread stops heart-beating, `main` stops sending `WATCHDOG=1`; systemd (`WatchdogSec=30`) kills and restarts kavixd.

### 8.4 CLI scanner
Same pattern in-process: one `walker` producer thread → bounded queue → N workers → results queue → main thread prints and aggregates. `--threads N` overrides. The GIL is released by `hashlib` (large buffers) and by blocking socket I/O to clamd, so threads give real parallelism here; `kavix bench threads` measures it.

---

## 9. CPU scheduling design

* Service level (systemd): `Nice=10`, `CPUWeight=20` (cgroup v2 share), `IOSchedulingClass=idle`.
* Thread level: each scan worker calls `os.sched_setscheduler(threading.get_native_id(), os.SCHED_IDLE, os.sched_param(0))` — on Linux this changes only that thread. The IPC thread stays SCHED_OTHER, so `kavix status` stays responsive while a heavy scan runs.
* `kavix sched [PID]`: policy name, nice, static/dynamic priority (`/proc/PID/stat` fields 18–19), RT priority, CPU affinity (`os.sched_getaffinity`), last CPU (field 39), voluntary/non-voluntary context switches (`/proc/PID/status`), `/proc/PID/sched` stats when present, system load and `procs_running` from `/proc/stat`, kernel version + note that the fair class is EEVDF on Linux ≥ 6.6. With `--threads`, the same per TID.
* Experiment (`kavix bench sched`): pin a fixed CPU-bound foreground job and a background hashing scan to **the same CPU** (`os.sched_setaffinity`) and measure the foreground job's wall time with background policy = none / SCHED_OTHER / SCHED_BATCH / SCHED_IDLE. Median of 3 runs after a warm-up. Output CSV + table. Expected shape: OTHER ≈ 2× slowdown, IDLE ≈ near baseline.

---

## 10. Deadlock detector

**Input:** `/proc/locks` (BSD `FLOCK`, `POSIX`, `OFDLCK`). Blocked requests appear as lines containing `->`; the file identity is `MAJ:MIN:INODE` (major/minor in hex).

**Algorithm:**
1. Parse every line → `(ordinal, blocked: bool, type, mode, pid, dev, inode)`. Skip OFD locks with pid −1 for graph purposes (no single owner) but list them.
2. Holders = non-blocked entries per `(dev, inode)`. For each blocked entry (waiter W) on `(dev, inode)` add edge **W → H** for every holder H ≠ W of that file. (Cross-check the pairing against `lslocks -o +BLOCKER --json` when available.)
3. Detect cycles with iterative DFS (white/grey/black). Each back edge yields a cycle.
4. Enrich: process name, state, start time, CPU time; resolve each file by scanning `/proc/<pid>/fd/*` of involved processes and matching `st_dev/st_ino`.
5. Report the cycle as a resource-allocation chain, evaluate the four Coffman conditions (mutual exclusion: exclusive lock modes; hold-and-wait: each pid in the cycle holds ≥1 and waits on ≥1; no preemption: advisory file locks are never revoked by the kernel; circular wait: the cycle).
6. Recovery suggestion: victim = least CPU time used (cheapest to restart), tie → youngest. Print `sudo kavix terminate <pid>`. Never act automatically.

**Output example (shape, not real data):**
```
DEADLOCK DETECTED — cycle of 2 processes
  PID 4211 deadlock_demo  ──waits for──▶  /tmp/kavix-demo/B.lock  ──held by──▶  PID 4212
  PID 4212 deadlock_demo  ──waits for──▶  /tmp/kavix-demo/A.lock  ──held by──▶  PID 4211
  Coffman: mutual-exclusion ✔ hold-and-wait ✔ no-preemption ✔ circular-wait ✔
  Suggested victim: PID 4212 (least CPU time) → sudo kavix terminate 4212
```
`--dot` writes a Graphviz file for the report. The daemon runs the same check every 10 s and emits `K-DLK-001` (high).

**Teaching contrast:** the kernel itself checks POSIX `fcntl(F_SETLKW)` requests and can fail them with `EDEADLK`; BSD `flock()` gets no such check, so those processes hang forever — Kavix fills that gap. (`deadlock_demo.py --posix` shows the kernel's EDEADLK; verify on the target kernel and report what actually happens.)

---

## 11. Data model

SQLite at `/var/lib/kavix/events.db`, WAL mode, `PRAGMA foreign_keys=ON`, all statements parameterised.

```sql
CREATE TABLE IF NOT EXISTS events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          TEXT NOT NULL,              -- ISO-8601 UTC, e.g. 2026-12-10T09:41:07.123Z
  type        TEXT NOT NULL,              -- see list below
  severity    TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  rule        TEXT,                       -- K-SCAN-001, K-PROC-003, ...
  source      TEXT NOT NULL,              -- watcher|sentinel|deadlock|cli|daemon
  actor_uid   INTEGER,                    -- from SO_PEERCRED
  pid         INTEGER,
  target      TEXT,                       -- path or process description
  sha256      TEXT,
  summary     TEXT NOT NULL,
  details     TEXT                        -- JSON
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_sev ON events(severity);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);  -- schema_version
```
Event types: `scan.result`, `threat.detected`, `process.indicator`, `deadlock.detected`, `action.terminate`, `action.quarantine`, `action.restore`, `audit.run`, `system.start`, `system.stop`, `system.warning`.
Retention: delete rows older than `retention_days` (default 30) once per hour, in the db-writer thread. The ISO ships **no** database; kavixd creates it on first start.

---

## 12. Installed filesystem layout

| Path | Owner / mode | Content |
|---|---|---|
| `/usr/lib/python3/dist-packages/kavix/` | root 0755/0644 | Python package |
| `/usr/bin/kavix`, `/usr/bin/kavix-notify`, `/usr/sbin/kavixd` | root 0755 | `python3 -I` launchers |
| `/usr/lib/systemd/system/kavixd.service` | root 0644 | unit |
| `/etc/kavix/kavix.toml` | root 0644 | config (no secrets) |
| `/etc/sysctl.d/90-kavix-hardening.conf` | root 0644 | hardening drop-in |
| `/etc/xdg/autostart/kavix-notify.desktop` | root 0644 | notifier autostart |
| `/usr/share/applications/kavix-center.desktop`, `kavix-scan-downloads.desktop` | root 0644 | menu entries |
| `/usr/share/icons/hicolor/scalable/apps/kavix.svg` | root 0644 | original icon |
| `/usr/share/kavix/signatures/sha256.txt` | root 0644 | hash blocklist (`<sha256>  <name>`) |
| `/usr/share/kavix/suid-baseline.txt` | root 0644 | SUID/SGID list captured at install/build |
| `/usr/lib/kavix/postinst.sh` | root 0755 | idempotent post-install (users, dirs, enable units) |
| `/var/lib/kavix/` | kavix:kavix 0750 | `events.db` (0640) |
| `/var/lib/kavix-quarantine/` | root:root 0700 | vault |
| `/run/kavix/kavixd.sock` | kavix 0666 | IPC socket (`RuntimeDirectory=kavix`) |

---

## 13. systemd unit (target; validate on Kali)

```ini
[Unit]
Description=Kavix Security Daemon
After=local-fs.target clamav-daemon.service
Wants=clamav-daemon.service

[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/sbin/kavixd
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
WatchdogSec=30
User=kavix
Group=kavix
RuntimeDirectory=kavix
RuntimeDirectoryMode=0755
StateDirectory=kavix
StateDirectoryMode=0750
AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=no
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
UMask=0027
Nice=10
CPUWeight=20
IOSchedulingClass=idle
MemoryMax=300M
TasksMax=64

[Install]
WantedBy=multi-user.target
```
`PrivateTmp=no` is deliberate (the watcher must see the real `/tmp`). After it is green, try adding `SystemCallFilter=@system-service` and `MemoryDenyWriteExecute=yes`; keep each only if all tests still pass. Record `systemd-analyze security kavixd` before/after as evidence. If `Type=notify` causes restart loops, switch to `Type=simple`, drop `WatchdogSec`, and note it.

---

## 14. CLI reference

| Command | Privilege | Behaviour |
|---|---|---|
| `kavix status` | user | Banner + daemon/clamd/signature age/watched dirs/thread table/event counts |
| `kavix scan PATH… [--threads N] [--engine auto\|hash\|clamd\|clamscan] [--json]` | user | Threaded scan with the caller's permissions; reports to daemon if running |
| `kavix eicar [DIR]` | user | Writes the harmless EICAR test file (default `~/Downloads/eicar-test.com`) |
| `kavix events [--follow] [--severity S] [--limit N] [--json]` | user | Event history / live feed |
| `kavix ps [--tree] [--user U] [--suspicious] [--threads PID]` | user (sudo for full exe visibility) | Process table from `/proc` |
| `kavix inspect PID [--scan]` | user/sudo | PCB view, threads, scheduling, memory, fd count, indicators; `--scan` scans `/proc/PID/exe` |
| `kavix terminate PID [--signal TERM\|KILL] [--yes]` | sudo for others' processes | Guardrails → typed confirmation → `pidfd_send_signal` → wait → optional KILL → logged |
| `kavix quarantine EVENT_ID\|PATH` / `kavix restore QID` / `kavix vault` | sudo | Vault operations with confirmation |
| `kavix sched [PID] [--threads]` | user | Scheduling inspector |
| `kavix deadlock [--watch] [--dot FILE]` | user (sudo for others' fds) | Wait-for graph + cycle detection |
| `kavix audit [--json]` | user (sudo for full checks) | Hardening posture score |
| `kavix bench threads\|sched [--out DIR]` | user | Experiments → CSV + table |
| `kavix top` | user | "Kavix Security Center" curses dashboard (read-only; `?` for keys) |

Exit codes: `0` ok/no threats · `1` threat or deadlock found · `2` usage/runtime error · `3` permission denied (re-run with sudo) · `4` daemon unavailable (only for daemon-only commands).

**Terminate guardrails:** refuse PID ≤ 1, kernel threads (ppid 2 or no exe), kavixd, the CLI itself and its ancestors (your terminal). Before signalling, re-check `starttime` to make sure the PID was not reused; use `os.pidfd_open` + `signal.pidfd_send_signal`. Confirmation requires typing the PID.

---

## 15. Configuration (`/etc/kavix/kavix.toml`, read with `tomllib`)

```toml
[daemon]
socket = "/run/kavix/kavixd.sock"
database = "/var/lib/kavix/events.db"
retention_days = 30
scan_workers = 4

[engines]
order = ["hash", "clamd", "clamscan"]
clamd_conf = "/etc/clamav/clamd.conf"
clamscan_fallback = true
hash_db = "/usr/share/kavix/signatures/sha256.txt"

[watcher]
enabled = true
dirs = ["/tmp", "/var/tmp", "/dev/shm", "/home/*/Downloads"]
ignore_suffixes = [".part", ".crdownload", ".tmp"]
max_bytes = 104857600

[sentinel]
enabled = true
interval_seconds = 5
cpu_percent = 80
cpu_samples = 3
zombie_threshold = 3
# K-PROC-005 never fires for parents with these command names (comm, as in /proc/PID/comm):
# systemd reaps in bursts (PID 1 is always skipped; this also covers `systemd --user`) and
# "(generators)" is systemd's short-lived generator runner. Add names here to silence other reapers.
zombie_ignore = ["systemd", "(generators)"]
cpu_allowlist = ["/usr/sbin/clamd", "/usr/bin/freshclam", "/usr/lib/xorg/Xorg"]

[deadlock]
enabled = true
interval_seconds = 10

[quarantine]
vault = "/var/lib/kavix-quarantine"

[notify]
min_severity = "medium"
```
Validate types and ranges on load; unknown keys → warning; `--config PATH` (on `kavix` and `kavixd`) or `KAVIX_CONFIG=/path/dev.toml` overrides the path (development). If no file exists, built-in defaults identical to the above apply.

---

## 16. ISO integration (Kali live-build)

* Build host: the Kali VM, in a native Linux directory (not a VMware shared folder), outside the git repo: `~/kavix-build/kali-live`.
* Repo: `https://gitlab.com/kalilinux/build-scripts/kali-live.git`, host packages `git live-build cdebootstrap curl`. Record the commit hash in `iso/kali-live.pin`.
* Distribution: `--distribution kali-last-snapshot` (a frozen release) — **do not build against kali-rolling this week**; a mid-week rolling change can break the build.
* Package list: in the variant's `package-lists/kali.list.chroot`, replace the big tools metapackage (`kali-linux-default`) with `kali-linux-core` plus a few tools (or `kali-linux-top10` if bandwidth allows). Append `iso/package-list.txt` (clamav, clamav-daemon, clamav-freshclam, clamdscan, python3, libnotify-bin, strace, sqlite3, util-linux, procps, …; verify names with `apt-cache policy`).
* Files: `make install DESTDIR=<kali-live>/kali-config/common/includes.chroot` (includes are copied after packages are installed).
* Hook: `kali-config/common/hooks/…/kavix.chroot` (check the exact hooks sub-directory in the checked-out repo) runs `/usr/lib/kavix/postinst.sh --chroot`: create `kavix` system user, dirs and modes, set `ConcurrentDatabaseReload no` in clamd.conf, capture SUID baseline, `chown clamav:clamav /var/lib/clamav/*`, `systemctl enable kavixd.service clamav-daemon.service`.
* Signatures: copy the build VM's freshly updated `/var/lib/clamav/*.cvd|*.cld` into the includes tree (never into git). Record their dates. The hash engine still detects EICAR if they are missing.
* Branding (low risk): wallpaper, `/etc/motd`, menu category, icon. Do not change `ID=kali` in `/etc/os-release` (Kali tooling relies on it); add `/etc/kavix-release` instead.
* Output: `images/*.iso` + `sha256sum` file; test in a **fresh** VMware VM (4–6 GB RAM, clamd alone holds ~1 GB+ of signatures).

---

## 17. Repository layout

```
Kavix-Linux/
├── CLAUDE.md                 # Claude Code project rules (auto-loaded)
├── README.md                 # portfolio-grade overview
├── Makefile                  # test, test-kali, install, uninstall, postinst, iso-stage, clean
├── pyproject.toml            # metadata + pytest config only
├── src/kavix/
│   ├── __init__.py  __main__.py  cli.py  ui.py  config.py
│   ├── procfs.py             # /proc parsing (stat, status, task, exe, fd, locks, net)
│   ├── events.py             # Event model + SQLite store
│   ├── ipc.py                # socket server/client, JSON lines, SO_PEERCRED
│   ├── engines/{__init__,hashsig,clamd,clamscan}.py
│   ├── scanner.py  quarantine.py  watcher.py  sdnotify.py
│   ├── processes.py  sched.py  deadlock.py  audit.py  bench.py
│   ├── daemon.py  notifier.py  tui.py  tui_model.py   # tui_model: poller thread -> snapshot; tui: drawing only
├── bin/{kavix,kavixd,kavix-notify}
├── scripts/{kx,kxd,make_wallpaper.py,plot_bench.py,collect_evidence.sh}   # dev + evidence helpers
├── packaging/{systemd,xdg,etc,sysctl,signatures,branding,icons}/  postinst.sh  prerm.sh
├── iso/{build-iso.sh,kali-live.pin,package-list.base.txt,package-list.txt,hooks/kavix.chroot}
├── demos/{deadlock_demo.py,zombie_demo.py,fake_miner.sh}
├── tests/{unit,integration,fixtures/proc}/
└── docs/{ARCHITECTURE.md,PLAN.md,DEMO.md,prompts/,results/}
```

---

## 18. Testing strategy

* **Unit (run anywhere, no root):** parsers against fixture files in `tests/fixtures/proc/` (captured from the real Kali kernel — include a `/proc/PID/stat` whose command name contains spaces and `)`), wait-for graph & cycle detection, verdict merging, config validation, IPC framing, event store (temp DB), quarantine (temp vault), clamd reply parser.
* **Integration (`KAVIX_INTEGRATION=1`, Kali only):** clamd FILDES against real clamd, inotify end-to-end, daemon start/stop under `systemd-run`, deadlock demo detection, sentinel on `fake_miner.sh`.
* **Acceptance:** the checklist in `docs/PLAN.md` on the dev VM (after `sudo make install`) and again on the booted ISO.

---

## 19. Future work (good closing slide)

fanotify-based on-access blocking (`clamonacc`), eBPF exec tracing, YARA rules, AppArmor profile for kavixd, signed .deb in a custom apt repo, persistence partition for the event DB on live USB.
