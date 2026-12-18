"""`kavix` — the Kavix command line."""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time

from kavix import __version__, config, procfs, ui
from kavix.ipc import Client, IPCError

EXIT_OK, EXIT_FOUND, EXIT_ERR, EXIT_PERM, EXIT_NODAEMON = 0, 1, 2, 3, 4


# ------------------------------------------------------------------ helpers
def client(cfg) -> Client:
    return Client(cfg["daemon"]["socket"])


def daemon_request(cfg, op, args=None, quiet=False):
    try:
        return client(cfg).request(op, args)
    except IPCError as e:
        if not quiet:
            ui.warn(f"daemon: {e.message}")
        return None


def need_root(what: str) -> bool:
    if os.geteuid() != 0:
        ui.err(f"{what} needs root — re-run with sudo")
        return False
    return True


def actor_uid() -> int:
    return int(os.environ.get("SUDO_UID", os.getuid()))


def local_time(iso: str) -> str:
    import calendar
    try:
        t = calendar.timegm(time.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S"))
        return time.strftime("%m-%d %H:%M:%S", time.localtime(t))
    except ValueError:
        return iso


# ------------------------------------------------------------------ status
def cmd_status(cfg, a):
    st = daemon_request(cfg, "status", quiet=True)
    if not a.json:
        print(ui.banner())
    if not st:
        print(ui.c("kavixd: not running", "red", "bold") + f"  (socket {cfg['daemon']['socket']})")
        print("  start it with: sudo systemctl start kavixd")
        from kavix.engines import build_engines
        for e in build_engines(cfg):
            print(f"  engine {e.name:<9} {e.health().get('state')}")
        return EXIT_NODAEMON
    if a.json:
        print(json.dumps(st, indent=2))
        return EXIT_OK
    up = st["uptime_s"]
    print(f"{ui.c('kavixd', 'teal', 'bold')}  {ui.c('● active', 'green')}  v{st['version']} · pid {st['pid']} · "
          f"up {up // 3600}h{up % 3600 // 60:02d}m · config {st['config']}")
    for name, h in st["engines"].items():
        state = h.get("state")
        col = "green" if state == "ready" else "yellow" if state == "loading" else "red"
        extra = h.get("version") or (f"{h['signatures']} hashes" if "signatures" in h else h.get("error", ""))
        print(f"  engine {name:<9} {ui.c(state, col)}  {ui.c(extra, 'grey')}")
    sig = st.get("signatures")
    if sig:
        print(f"  ClamAV signatures: {sig['date']} ({sig['age_days']} days old)")
    print(f"  watching: {', '.join(st['watched_dirs']) or '-'}")
    print(f"  queues: scan {st['queues']['scan']} · events {st['queues']['events']} · "
          f"subscribers {st['subscribers']}")
    s = st["stats"]
    print(f"  since start: {s['files_scanned']} files scanned · {s['threats']} threats · {s['indicators']} process "
          f"indicators · {s['deadlocks']} deadlocks")
    c24 = st["counts_24h"]
    print("  last 24 h: " + (" · ".join(f"{ui.sev(k)} {v}" for k, v in c24.items()) or "no events"))
    print()
    rows = [[t["tid"], t["name"], ui.c(t["policy"], "yellow") if t["policy"] == "IDLE" else t["policy"],
             f"{t['cpu_s']:.2f}s", "-" if t["heartbeat_age"] is None else f"{t['heartbeat_age']}s ago"]
            for t in st["threads"]]
    print(ui.table(rows, ["TID", "THREAD", "POLICY", "CPU", "HEARTBEAT"]))
    return EXIT_OK


# ------------------------------------------------------------------ scan
def cmd_scan(cfg, a):
    from kavix.engines import build_engines
    from kavix.scanner import Scanner
    engines = build_engines(cfg, a.engine)
    names = [e.name for e in engines]
    clamd = next((e for e in engines if e.name == "clamd"), None)
    if clamd and not clamd.available():
        ui.warn(f"clamd unavailable ({clamd.health().get('error', '')}) — continuing with: "
                + ", ".join(n for n in names if n != "clamd"))
    threads = a.threads or min(4, os.cpu_count() or 1)
    t0 = time.perf_counter()
    counts = {"files": 0, "clean": 0, "infected": 0, "error": 0, "skipped": 0}
    tty = sys.stdout.isatty() and not a.json

    def on_result(r):
        counts["files"] += 1
        counts[r.status] += 1
        if r.status == "infected" and not a.json:
            sigs = ", ".join(f"{d['signature']} [{d['engine']}]" for d in r.detections)
            print(("\r\x1b[K" if tty else "") + ui.c("✖ INFECTED ", "red", "bold") + f"{r.path}  {ui.c(sigs, 'red')}")
        elif tty and counts["files"] % 25 == 0:
            print(f"\r\x1b[K  scanned {counts['files']} files · {counts['infected']} threats", end="", flush=True)

    try:
        results = Scanner(engines, threads=threads).run(a.paths, cross_fs=a.cross_fs, on_result=on_result)
    except KeyboardInterrupt:
        print("\ninterrupted")
        return 130
    dt = time.perf_counter() - t0
    if tty:
        print("\r\x1b[K", end="")
    infected = [r for r in results if r.status == "infected"]
    rep = daemon_request(cfg, "scan.report", {"results": [r.to_dict() for r in infected[:200]], "counts": counts,
                                              "cmdline": " ".join(sys.argv)}, quiet=True)
    if a.json:
        print(json.dumps({"counts": counts, "seconds": round(dt, 3), "threads": threads, "engines": names,
                          "results": [r.to_dict() for r in results if r.status != "clean"]}, indent=2))
        return EXIT_FOUND if infected else EXIT_OK
    print(ui.table([[counts["files"], ui.c(counts["infected"], "red", "bold") if counts["infected"] else 0,
                     counts["error"], counts["skipped"], f"{dt:.2f}s", threads, "+".join(names)]],
                   ["FILES", "INFECTED", "ERRORS", "SKIPPED", "TIME", "THREADS", "ENGINES"]))
    if a.verbose:
        for r in results:
            if r.status in ("error", "skipped"):
                print(ui.c(f"  {r.status}: {r.path} — {'; '.join(r.errors)}", "grey"))
    if rep is None:
        print(ui.c("  (not logged: daemon not running)", "grey"))
    elif infected:
        for r, eid in zip(infected, rep.get("ids", [])):
            print(f"  event #{eid}: {r.path}  →  quarantine with: {ui.c(f'sudo kavix quarantine {eid}', 'bold')}")
    return EXIT_FOUND if infected else EXIT_OK


def cmd_eicar(cfg, a):
    from kavix.scanner import eicar_bytes
    d = os.path.expanduser(a.dir)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "eicar-test.com")
    with open(path, "wb") as fh:
        fh.write(eicar_bytes())
    ui.ok(f"wrote {path}")
    print(ui.c("  This is the harmless EICAR antivirus test file — every scanner detects it, it does nothing.", "grey"))
    return EXIT_OK


# ------------------------------------------------------------------ events
def print_event(ev):
    sev = ev["severity"]
    print(ui.c(f"{'#' + str(ev['id']):>6}", "bold") + f"  {local_time(ev['ts'])}  " +
          ui.c(f"{sev.upper():<8}", ui.SEV_COLOR.get(sev, "grey"), "bold") + "  " +
          ui.c(f"{ev['type']:<18}", "cyan") + f"  {ev['summary']}")


def cmd_events(cfg, a):
    try:
        if a.follow:
            print(ui.c(f"following events ≥ {a.severity} (Ctrl-C to stop)…", "grey"))
            for ev in client(cfg).subscribe(a.severity):
                if a.json:
                    print(json.dumps(ev), flush=True)
                else:
                    print_event(ev)
                    sys.stdout.flush()
            return EXIT_OK
        evs = client(cfg).request("events.query", {"limit": a.limit, "min_severity": a.severity, "type": a.type})["events"]
    except KeyboardInterrupt:
        return EXIT_OK
    except IPCError as e:
        ui.err(e.message)
        return EXIT_NODAEMON
    if a.json:
        print(json.dumps(evs, indent=2))
    elif not evs:
        print("no events yet")
    for ev in ([] if a.json else evs):
        print_event(ev)
    return EXIT_OK


# ------------------------------------------------------------------ vault
def cmd_quarantine(cfg, a):
    from kavix import quarantine
    from kavix.engines import build_engines
    from kavix.scanner import scan_path
    if not need_root("quarantine"):
        return EXIT_PERM
    target = a.target
    if target.isdigit():
        r = daemon_request(cfg, "events.get", {"id": int(target)})
        if not r:
            return EXIT_NODAEMON
        target = r["event"].get("target")
        if not target or target.startswith("/proc/"):
            ui.err(f"event #{a.target} has no file to quarantine ({target})")
            return EXIT_ERR
    res = scan_path(build_engines(cfg), target)
    if res.status == "skipped":
        ui.err(f"{target}: {'; '.join(res.errors)}")
        return EXIT_ERR
    print(f"  file      {target}\n  sha256    {res.sha256}\n  verdict   " +
          (ui.c(', '.join(d['signature'] + ' [' + d['engine'] + ']' for d in res.detections), 'red') if res.detections
           else ui.c("no detection now (quarantining anyway)", "yellow")))
    if not a.yes and not ui.confirm("quarantine", "Move this file into the locked vault?"):
        print("cancelled")
        return EXIT_ERR
    meta = quarantine.quarantine(target, cfg["quarantine"]["vault"], res.detections, actor_uid())
    ui.ok(f"quarantined as {meta['qid']} → {cfg['quarantine']['vault']} (mode 0000, root-only)")
    daemon_request(cfg, "action.report", {"type": "action.quarantine", "summary": f"Quarantined {target} as {meta['qid']}",
                                          "target": target, "actor_uid": actor_uid(), "details": meta}, quiet=True)
    return EXIT_OK


def cmd_restore(cfg, a):
    from kavix import quarantine
    if not need_root("restore"):
        return EXIT_PERM
    if not a.yes and not ui.confirm("restore", f"Restore {a.qid} from the vault?"):
        print("cancelled")
        return EXIT_ERR
    try:
        dest = quarantine.restore(a.qid, cfg["quarantine"]["vault"], a.to)
    except FileExistsError as e:
        ui.err(f"{e} already exists — use --to PATH")
        return EXIT_ERR
    except FileNotFoundError:
        ui.err(f"no vault entry {a.qid}")
        return EXIT_ERR
    ui.ok(f"restored to {dest}")
    daemon_request(cfg, "action.report", {"type": "action.restore", "summary": f"Restored {a.qid} to {dest}",
                                          "target": dest, "actor_uid": actor_uid()}, quiet=True)
    return EXIT_OK


def cmd_vault(cfg, a):
    from kavix import quarantine
    if not need_root("listing the vault"):
        return EXIT_PERM
    items = quarantine.list_vault(cfg["quarantine"]["vault"])
    if not items:
        print("vault is empty")
    rows = [[m["qid"], m["original_path"], ui.human_bytes(m["size"]),
             ", ".join(d["signature"] for d in m["detections"]) or "-", m["quarantined_at"]] for m in items]
    if rows:
        print(ui.table(rows, ["QID", "ORIGINAL PATH", "SIZE", "DETECTION", "WHEN (UTC)"]))
    return EXIT_OK


# ------------------------------------------------------------------ processes
def cmd_ps(cfg, a):
    from kavix import processes
    if a.threads:
        tasks = procfs.list_tasks(a.threads)
        if not tasks:
            ui.err(f"no process {a.threads}")
            return EXIT_ERR
        rows = [[t["tid"], t["comm"], t["state"], ui.c(t["policy"], "yellow") if t["policy"] == "IDLE" else t["policy"],
                 t["nice"], f"{t['cpu_s']:.2f}s", t["processor"], t["vol"], t["nonvol"]] for t in tasks]
        print(ui.table(rows, ["TID", "THREAD", "S", "POLICY", "NI", "CPU", "LAST-CPU", "VOL-CS", "INVOL-CS"]))
        return EXIT_OK
    before = procfs.snapshot(full=False)
    time.sleep(0.5)
    snap = procfs.snapshot()
    cpu = procfs.cpu_percent(before, snap, 0.5)
    if a.user:
        snap = {p: v for p, v in snap.items() if v.user == a.user}
    if os.geteuid() != 0:
        print(ui.c("(run with sudo for full executable visibility)", "grey"))
    if a.suspicious:
        found = processes.indicators(snap, {p: [v] for p, v in cpu.items()}, cpu_samples=1,
                                     zombie_threshold=cfg["sentinel"]["zombie_threshold"],
                                     zombie_ignore=tuple(cfg["sentinel"]["zombie_ignore"]))
        if not found:
            ui.ok("no suspicious processes")
            return EXIT_OK
        rows = [[f.pid, f.comm, ui.c(f.rule, "red"), ui.sev(f.severity), f.message] for f in found]
        print(ui.table(rows, ["PID", "COMM", "RULE", "SEVERITY", "INDICATOR"]))
        return EXIT_FOUND
    if a.tree:
        label = lambda p: (f"{ui.c(p.pid, 'bold')} {ui.c(p.state, ui.STATE_COLOR.get(p.state, 'grey'))} "
                           f"{p.comm}" + (ui.c("  " + " ".join(p.cmdline)[:60], "grey") if p.cmdline else ""))
        print("\n".join(processes.render_tree(snap, label)))
        return EXIT_OK
    rows = []
    for p in sorted(snap.values(), key=lambda p: -cpu.get(p.pid, 0)):
        rows.append([p.pid, p.ppid, p.user[:10], ui.c(p.state, ui.STATE_COLOR.get(p.state, "grey")),
                     f"{cpu.get(p.pid, 0):5.1f}", ui.human_bytes(p.rss_bytes), p.num_threads, p.nice,
                     (" ".join(p.cmdline) or f"[{p.comm}]")[:70]])
    print(ui.table(rows[: a.limit], ["PID", "PPID", "USER", "S", "%CPU", "RSS", "THR", "NI", "COMMAND"]))
    return EXIT_OK


def cmd_inspect(cfg, a):
    from kavix import processes, sched
    p = procfs.read_proc(a.pid)
    if not p:
        ui.err(f"no process {a.pid}")
        return EXIT_ERR
    st = procfs.read_status(a.pid)
    sec = lambda t: print("\n" + ui.c(t, "teal", "bold"))
    print(ui.c(f"Process {p.pid} — {p.comm}", "bold") + ui.c("   (fields read from /proc/{pid}/stat and status = the PCB)", "grey"))
    sec("Identity")
    print(f"  command   {' '.join(p.cmdline) or '[kernel thread]'}\n  user      {p.user} (uid {p.uid})\n"
          f"  started   {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(procfs.proc_start_epoch(p)))}")
    sec("State")
    print(f"  {p.state} = {procfs.STATE_NAMES.get(p.state, '?')}" + ("   (kernel thread)" if p.is_kernel_thread else ""))
    sec("Parent chain")
    chain = processes.ancestors(p.pid)
    print("  " + "  ←  ".join(f"{pid} {(procfs.read_proc(pid, False) or p).comm}" for pid in chain))
    sec("Scheduling")
    try:
        sv = sched.process_view(p.pid)
        print(f"  policy {sv['policy']} · nice {sv['nice']} · priority {sv['priority']} · last CPU {sv['last_cpu']} · "
              f"affinity {sv['affinity']}\n  context switches: {sv['voluntary_switches']} voluntary / "
              f"{sv['involuntary_switches']} involuntary → {sv['behaviour']} · CPU time {sv['cpu_time_s']:.2f}s")
    except ProcessLookupError:
        pass
    sec("Memory")
    print(f"  resident {st.get('VmRSS', '-')} · virtual {ui.human_bytes(p.vsize)}")
    sec("Threads")
    print(f"  {p.num_threads} thread(s) — see: kavix ps --threads {p.pid}")
    sec("Open files")
    n = procfs.fd_count(p.pid)
    print(f"  {n if n is not None else '? (needs sudo)'} file descriptors")
    sec("Executable")
    if p.exe:
        print(f"  {p.exe}" + (ui.c("   (DELETED from disk while running)", "red", "bold") if p.exe_deleted else ""))
    else:
        print("  ? (needs sudo to read /proc/PID/exe)" if not p.is_kernel_thread else "  none (kernel thread)")
    sec("Indicators")
    found = [f for f in processes.indicators({p.pid: p} | {q.pid: q for q in procfs.snapshot(False).values() if q.ppid == p.pid},
                                             None, zombie_threshold=cfg["sentinel"]["zombie_threshold"],
                                             zombie_ignore=tuple(cfg["sentinel"]["zombie_ignore"])) if f.pid == p.pid]
    print("\n".join(f"  {ui.c(f.rule, 'red')} {ui.sev(f.severity)} {f.message}" for f in found) or ui.c("  none", "green"))
    if a.scan:
        from kavix.engines import build_engines
        from kavix.scanner import scan_path
        sec("Scan of the running binary (/proc/PID/exe)")
        r = scan_path(build_engines(cfg), f"/proc/{p.pid}/exe", follow=True)
        if r.status == "infected":
            print("  " + ui.c("INFECTED: " + ", ".join(d["signature"] for d in r.detections), "red", "bold"))
        else:
            print(f"  {r.status}" + (f" — {'; '.join(r.errors)}" if r.errors else "") + (f" · sha256 {r.sha256}" if r.sha256 else ""))
    return EXIT_FOUND if found else EXIT_OK


def cmd_terminate(cfg, a):
    from kavix import processes
    reason = processes.refuse_reason(a.pid)
    if reason:
        ui.err(f"refused: {reason}")
        return EXIT_ERR
    p = procfs.read_proc(a.pid)
    sig = signal.SIGKILL if a.signal.upper() == "KILL" else signal.SIGTERM
    print(f"  PID {p.pid} · {p.comm} · user {p.user} · state {p.state}\n  command {' '.join(p.cmdline)[:120]}")
    if not a.yes and not ui.confirm(str(p.pid), f"Send {signal.Signals(sig).name} to this process?"):
        print("cancelled")
        return EXIT_ERR
    try:
        processes.signal_process(p.pid, p.starttime, sig)
    except PermissionError:
        ui.err("permission denied — re-run with sudo")
        return EXIT_PERM
    except ProcessLookupError as e:
        ui.err(str(e) or "process already gone")
        return EXIT_ERR
    gone = processes.wait_gone(p.pid, p.starttime, 5)
    if not gone and sig == signal.SIGTERM and not a.yes:
        if ui.confirm("KILL", "Still running after SIGTERM. Force it with SIGKILL?"):
            processes.signal_process(p.pid, p.starttime, signal.SIGKILL)
            gone = processes.wait_gone(p.pid, p.starttime, 3)
            sig = signal.SIGKILL
    (ui.ok if gone else ui.warn)(f"PID {p.pid} {'terminated' if gone else 'still running'} ({signal.Signals(sig).name})")
    if os.geteuid() == 0:
        daemon_request(cfg, "action.report", {"type": "action.terminate", "pid": p.pid, "target": p.comm,
                                              "summary": f"Terminated PID {p.pid} ({p.comm}) with {signal.Signals(sig).name}",
                                              "actor_uid": actor_uid()}, quiet=True)
    return EXIT_OK if gone else EXIT_ERR


# ------------------------------------------------------------------ OS concepts
def cmd_sched(cfg, a):
    from kavix import sched
    if a.pid is None:
        s = sched.system_view()
        print(ui.c(s["kernel"], "bold"))
        print(f"  CPUs online {s['cpus']} · load {' '.join(f'{x:.2f}' for x in s['loadavg'])} · runnable now "
              f"{s.get('procs_running')} · blocked on I/O {s.get('procs_blocked')} · context switches since boot {s.get('ctxt')}")
        print("  processes by policy: " + " · ".join(f"{k} {v}" for k, v in sorted(s["policies"].items())))
        return EXIT_OK
    try:
        v = sched.process_view(a.pid)
    except ProcessLookupError:
        ui.err(f"no process {a.pid}")
        return EXIT_ERR
    print(ui.c(f"PID {v['pid']} {v['comm']}", "bold") + f" — policy {v['policy']}, nice {v['nice']}, priority {v['priority']}, "
          f"RT priority {v['rt_priority']}")
    print(f"  affinity CPUs {v['affinity']} · last ran on CPU {v['last_cpu']} · CPU time {v['cpu_time_s']:.2f}s")
    print(f"  context switches: {v['voluntary_switches']} voluntary / {v['involuntary_switches']} involuntary → {v['behaviour']}")
    if v["sched"]:
        print("  /proc/PID/sched: " + " · ".join(f"{k} {val}" for k, val in v["sched"].items()))
    if a.threads:
        rows = [[t["tid"], t["comm"], ui.c(t["policy"], "yellow") if t["policy"] == "IDLE" else t["policy"], t["nice"],
                 f"{t['cpu_s']:.2f}s", t["processor"], t["vol"], t["nonvol"]] for t in v["threads"]]
        print(ui.table(rows, ["TID", "THREAD", "POLICY", "NI", "CPU", "LAST-CPU", "VOL-CS", "INVOL-CS"]))
    return EXIT_OK


def cmd_deadlock(cfg, a):
    from kavix import deadlock
    while True:
        rep = deadlock.analyze()
        if a.json:
            print(json.dumps(rep, indent=2))
        else:
            if a.watch:
                print("\x1b[2J\x1b[H" + ui.c(f"kavix deadlock --watch · {time.strftime('%H:%M:%S')}", "grey"))
            print(deadlock.render(rep, ui.c))
        if a.dot:
            with open(a.dot, "w") as fh:
                fh.write(deadlock.to_dot(rep))
            print(ui.c(f"  graph written to {a.dot} (render: dot -Tpng {a.dot} -o waitfor.png)", "grey"))
        if not a.watch:
            return EXIT_FOUND if rep["cycles"] else EXIT_OK
        try:
            time.sleep(2)
        except KeyboardInterrupt:
            return EXIT_OK


def cmd_audit(cfg, a):
    from kavix import audit
    st = daemon_request(cfg, "status", quiet=True)
    rep = audit.run_all(st)
    daemon_request(cfg, "audit.report", {"score": rep["score"], "label": rep["label"]}, quiet=True)
    if a.json:
        print(json.dumps(rep, indent=2))
        return EXIT_OK
    col = {"PASS": "green", "WARN": "yellow", "FAIL": "red", "SKIP": "grey"}
    rows = [[c["id"], ui.c(c["status"], col[c["status"]], "bold"), c["title"], ui.c(c["reason"], "grey")] for c in rep["checks"]]
    print(ui.table(rows, ["CHECK", "RESULT", "WHAT", "DETAIL"]))
    sc = rep["score"]
    print("\n  Security posture: " + ui.c(f"{sc}/100 — {rep['label']}", "green" if sc >= 85 else "yellow" if sc >= 60 else "red", "bold"))
    if os.geteuid() != 0:
        print(ui.c("  (some checks are skipped without sudo)", "grey"))
    return EXIT_OK


def cmd_bench(cfg, a):
    from kavix import bench
    if a.kind == "threads":
        print(ui.c(f"Thread scaling: hashing {a.files} × {a.size} MiB files (median of 3, warm cache)", "bold"))
        bench.bench_threads(a.files, a.size)
    else:
        print(ui.c("Scheduling: foreground job + background scan pinned to CPU 0 (median of 3)", "bold"))
        bench.bench_sched()
    return EXIT_OK


def cmd_top(cfg, a):
    from kavix import tui
    tui.run(cfg)
    return EXIT_OK


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="kavix", description="Kavix Linux — OS-level defence for Kali")
    ap.add_argument("--version", action="version", version=f"kavix {__version__}")
    ap.add_argument("--config", help="config file (default /etc/kavix/kavix.toml or $KAVIX_CONFIG)")
    sub = ap.add_subparsers(dest="cmd", metavar="COMMAND")

    p = sub.add_parser("status", help="daemon, engines, threads and event counts"); p.add_argument("--json", action="store_true"); p.set_defaults(fn=cmd_status)
    p = sub.add_parser("scan", help="scan files or folders (multi-threaded)")
    p.add_argument("paths", nargs="+"); p.add_argument("--threads", type=int)
    p.add_argument("--engine", choices=["auto", "hash", "clamd", "clamscan"], default="auto")
    p.add_argument("--cross-fs", action="store_true"); p.add_argument("--json", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true"); p.set_defaults(fn=cmd_scan)
    p = sub.add_parser("eicar", help="write the harmless EICAR antivirus test file"); p.add_argument("dir", nargs="?", default="~/Downloads"); p.set_defaults(fn=cmd_eicar)
    p = sub.add_parser("events", help="event history or live feed")
    p.add_argument("--follow", "-f", action="store_true"); p.add_argument("--severity", default="info")
    p.add_argument("--limit", type=int, default=20); p.add_argument("--type"); p.add_argument("--json", action="store_true"); p.set_defaults(fn=cmd_events)
    p = sub.add_parser("quarantine", help="(sudo) move a detected file into the vault"); p.add_argument("target", help="EVENT_ID or PATH"); p.add_argument("--yes", action="store_true"); p.set_defaults(fn=cmd_quarantine)
    p = sub.add_parser("restore", help="(sudo) restore a file from the vault"); p.add_argument("qid"); p.add_argument("--to"); p.add_argument("--yes", action="store_true"); p.set_defaults(fn=cmd_restore)
    p = sub.add_parser("vault", help="(sudo) list quarantined files"); p.set_defaults(fn=cmd_vault)
    p = sub.add_parser("ps", help="process table read from /proc")
    p.add_argument("--tree", action="store_true"); p.add_argument("--user"); p.add_argument("--suspicious", action="store_true")
    p.add_argument("--threads", type=int, metavar="PID"); p.add_argument("--limit", type=int, default=40); p.set_defaults(fn=cmd_ps)
    p = sub.add_parser("inspect", help="PCB view of one process"); p.add_argument("pid", type=int); p.add_argument("--scan", action="store_true"); p.set_defaults(fn=cmd_inspect)
    p = sub.add_parser("terminate", help="safely end a process (pidfd, typed confirmation)")
    p.add_argument("pid", type=int); p.add_argument("--signal", default="TERM", choices=["TERM", "KILL", "term", "kill"])
    p.add_argument("--yes", action="store_true"); p.set_defaults(fn=cmd_terminate)
    p = sub.add_parser("sched", help="CPU scheduling inspector"); p.add_argument("pid", type=int, nargs="?"); p.add_argument("--threads", action="store_true"); p.set_defaults(fn=cmd_sched)
    p = sub.add_parser("deadlock", help="detect deadlocked processes (wait-for graph)")
    p.add_argument("--watch", action="store_true"); p.add_argument("--dot"); p.add_argument("--json", action="store_true"); p.set_defaults(fn=cmd_deadlock)
    p = sub.add_parser("audit", help="hardening posture score (read-only)"); p.add_argument("--json", action="store_true"); p.set_defaults(fn=cmd_audit)
    p = sub.add_parser("bench", help="experiments: thread scaling / scheduling policy")
    p.add_argument("kind", choices=["threads", "sched"]); p.add_argument("--files", type=int, default=400); p.add_argument("--size", type=int, default=1); p.set_defaults(fn=cmd_bench)
    p = sub.add_parser("top", help="live security dashboard"); p.set_defaults(fn=cmd_top)
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    if not getattr(a, "fn", None):
        print(ui.banner())
        ap.print_help()
        return EXIT_OK
    try:
        cfg = config.load(a.config)
    except (ValueError, OSError) as e:
        ui.err(f"bad configuration: {e}")
        return EXIT_ERR
    try:
        return a.fn(cfg, a)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return EXIT_OK
