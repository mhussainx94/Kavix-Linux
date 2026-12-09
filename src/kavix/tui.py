"""`kavix top` — live security dashboard (curses, standard library only)."""
from __future__ import annotations

import collections
import curses
import os
import socket
import threading
import time

from kavix import deadlock, procfs
from kavix.ipc import Client, IPCError

SEV_PAIR = {"info": 6, "low": 4, "medium": 3, "high": 2, "critical": 5}


class Model:
    def __init__(self, sock_path: str):
        self.client = Client(sock_path, timeout=2)
        self.sock_path = sock_path
        self.feed: collections.deque = collections.deque(maxlen=12)
        self.status: dict | None = None
        self.findings: list = []
        self.dl: dict = {"cycles": []}
        self.top: list = []
        self.msg = "q quit · s scan ~/Downloads · d deadlock check · r refresh"
        self.prev = procfs.snapshot(full=False)
        self.prev_t = time.monotonic()
        threading.Thread(target=self._subscribe, daemon=True).start()

    def _subscribe(self):
        while True:
            try:
                for ev in Client(self.sock_path).subscribe("low"):
                    self.feed.appendleft(ev)
            except (IPCError, OSError, ValueError):
                pass
            time.sleep(3)

    def refresh(self):
        try:
            self.status = self.client.request("status")
            self.findings = self.client.request("sentinel.findings").get("findings", [])
            if not self.feed:
                for ev in self.client.request("events.query", {"limit": 12, "min_severity": "low"})["events"]:
                    self.feed.appendleft(ev)
        except (IPCError, OSError, ValueError):
            self.status = None
        cur, t = procfs.snapshot(full=False), time.monotonic()
        cpu = procfs.cpu_percent(self.prev, cur, t - self.prev_t)
        self.prev, self.prev_t = cur, t
        self.top = sorted(((pct, cur[p]) for p, pct in cpu.items() if p in cur), key=lambda x: -x[0])[:6]

    def deadlock_check(self):
        self.dl = deadlock.analyze()
        n = len(self.dl["cycles"])
        self.msg = f"deadlock check: {'NO deadlock' if not n else f'{n} cycle(s) found — run kavix deadlock'}"

    def scan_downloads(self):
        def run():
            from kavix import config
            from kavix.engines import build_engines
            from kavix.scanner import Scanner
            d = os.path.expanduser("~/Downloads")
            self.msg = f"scanning {d} …"
            res = Scanner(build_engines(config.load()), threads=4).run([d])
            bad = [r for r in res if r.status == "infected"]
            self.msg = f"scan done: {len(res)} files, {len(bad)} infected" + (" — see kavix scan for details" if bad else "")
        threading.Thread(target=run, daemon=True).start()


def put(win, y, x, text, attr=0):
    h, w = win.getmaxyx()
    if 0 <= y < h and x < w:
        try:
            win.addnstr(y, x, text, max(0, w - x - 1), attr)
        except curses.error:
            pass


def box(win, y, x, h, w, title):
    for i in range(h):
        put(win, y + i, x, "│" if 0 < i < h - 1 else "", curses.color_pair(7))
        put(win, y + i, x + w - 1, "│" if 0 < i < h - 1 else "", curses.color_pair(7))
    put(win, y, x, "┌" + "─" * (w - 2) + "┐", curses.color_pair(7))
    put(win, y + h - 1, x, "└" + "─" * (w - 2) + "┘", curses.color_pair(7))
    put(win, y, x + 2, f" {title} ", curses.color_pair(1) | curses.A_BOLD)


def draw(scr, m: Model):
    scr.erase()
    h, w = scr.getmaxyx()
    if h < 24 or w < 90:
        put(scr, 0, 0, f"Terminal too small ({w}x{h}) — need at least 90x24. q to quit.")
        return
    st = m.status
    put(scr, 0, 1, "KAVIX", curses.color_pair(1) | curses.A_BOLD)
    put(scr, 0, 7, f"security dashboard · {socket.gethostname()} · load {os.getloadavg()[0]:.2f} · "
                   f"{time.strftime('%H:%M:%S')}", curses.color_pair(6))
    if st:
        clamd = st["engines"].get("clamd", {}).get("state", "off")
        sig = st.get("signatures") or {}
        line = (f"kavixd ● up {st['uptime_s'] // 60} min · pid {st['pid']} · clamd {clamd}"
                f"{' · signatures ' + sig['date'] if sig else ''} · watching {len(st['watched_dirs'])} dirs · "
                f"scanned {st['stats']['files_scanned']} · threats {st['stats']['threats']}")
        put(scr, 1, 1, line, curses.color_pair(4 if clamd == "ready" else 3))
    else:
        put(scr, 1, 1, "kavixd ○ not reachable — start it: sudo systemctl start kavixd", curses.color_pair(2) | curses.A_BOLD)
    half = w // 2
    top_h = max(8, (h - 5) // 2)
    box(scr, 3, 0, top_h, half, "THREAT FEED")
    for i, ev in enumerate(list(m.feed)[: top_h - 2]):
        t = ev.get("ts", "")[11:19]
        attr = curses.color_pair(SEV_PAIR.get(ev.get("severity"), 6))
        put(scr, 4 + i, 2, f"{t} {ev.get('severity', '')[:4].upper():<4} {ev.get('summary', '')}"[: half - 4], attr)
    box(scr, 3, half, top_h, w - half, "SUSPICIOUS PROCESSES")
    for i, f in enumerate(m.findings[: top_h - 2]):
        put(scr, 4 + i, half + 2, f"{f['rule']} pid {f['pid']:<7} {f['comm'][:14]:<14} {f['message']}"[: w - half - 4],
            curses.color_pair(SEV_PAIR.get(f["severity"], 3)))
    if not m.findings:
        put(scr, 4, half + 2, "none", curses.color_pair(4))
    y2 = 3 + top_h
    bot_h = h - y2 - 1
    box(scr, y2, 0, bot_h, half, "KAVIXD THREADS  (tid · policy · cpu)")
    for i, t in enumerate((st or {}).get("threads", [])[: bot_h - 2]):
        pol = t["policy"]
        put(scr, y2 + 1 + i, 2, f"{t['tid']:<8} {t['name']:<16} {pol:<6} {t['cpu_s']:>7.2f}s",
            curses.color_pair(3 if pol == "IDLE" else 6))
    box(scr, y2, half, bot_h, w - half, "TOP CPU  ·  DEADLOCK MONITOR")
    for i, (pct, p) in enumerate(m.top[: max(0, bot_h - 5)]):
        put(scr, y2 + 1 + i, half + 2, f"{pct:5.1f}%  {p.pid:<7} {p.comm[:20]}", curses.color_pair(6))
    cyc = m.dl.get("cycles", [])
    put(scr, y2 + bot_h - 2, half + 2, ("DEADLOCK: " + " ⇄ ".join(str(p) for p in cyc[0]["pids"])) if cyc
        else "deadlock monitor: OK (press d to check now)", curses.color_pair(2 if cyc else 4) | curses.A_BOLD)
    put(scr, h - 1, 1, m.msg, curses.color_pair(6))


def _main(scr, sock_path: str):
    curses.curs_set(0)
    curses.start_color()
    curses.use_default_colors()
    for i, col in enumerate([curses.COLOR_CYAN, curses.COLOR_RED, curses.COLOR_YELLOW, curses.COLOR_GREEN,
                             curses.COLOR_MAGENTA, curses.COLOR_WHITE, curses.COLOR_BLUE], start=1):
        curses.init_pair(i, col, -1)
    scr.timeout(1000)
    m = Model(sock_path)
    last = 0.0
    while True:
        if time.monotonic() - last >= 1:
            m.refresh()
            last = time.monotonic()
        draw(scr, m)
        scr.refresh()
        k = scr.getch()
        if k in (ord("q"), 27):
            return
        if k == ord("d"):
            m.deadlock_check()
        elif k == ord("s"):
            m.scan_downloads()
        elif k == ord("r"):
            last = 0


def run(sock_path: str):
    curses.wrapper(_main, sock_path)
