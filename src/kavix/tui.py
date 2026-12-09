"""`kavix top` — Kavix Security Center (curses, standard library only, read-only).

Drawing only: every number comes from `tui_model.Model.snapshot()`, which a background thread refreshes.
Only single-width glyphs are used so that columns line up in any terminal.
"""
from __future__ import annotations

import curses
import os
import time
import unicodedata

from kavix.events import sev_rank
from kavix.processes import RULES
from kavix.tui_model import UNAVAILABLE, Model, Snapshot

MIN_W, MIN_H = 100, 30
SPARK = "▁▂▃▄▅▆▇█"
ICONS = {"threat": "✖", "process": "◆", "deadlock": "⇄", "audit": "✔", "scan": "●", "action": "▲", "system": "·"}

# colour roles -> pair number
BRAND, IPC, AMBER, RED, GREEN, DIM, TEXT, BORDER, INFO = range(1, 10)
PILL = {"info": "INFO", "low": "LOW", "medium": "MED", "high": "HIGH", "critical": "CRIT"}
SEV_ROLE = {"info": DIM, "low": INFO, "medium": AMBER, "high": RED, "critical": RED}


# ---------------------------------------------------------------- pure helpers (unit-tested)
def cell_width(ch: str) -> int:
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def clean(text) -> str:
    """Printable, single-line text: control characters (from comm names, paths) become '?'."""
    return "".join("?" if (unicodedata.category(c) in ("Cc", "Cs") or c in "\t\r\n") else c for c in str(text))


def text_width(text: str) -> int:
    return sum(cell_width(c) for c in text)


def trunc(text, width: int) -> str:
    """Fit `text` into `width` terminal cells, ending with '…' when cut. Wide characters count as 2."""
    text = clean(text)
    if width <= 0:
        return ""
    if text_width(text) <= width:
        return text
    out, used = [], 0
    for c in text:
        w = cell_width(c)
        if used + w > width - 1:
            break
        out.append(c)
        used += w
    return "".join(out) + "…"


def pad(text, width: int) -> str:
    t = trunc(text, width)
    return t + " " * (width - text_width(t))


def sparkline(values: list[int | float], width: int | None = None) -> str:
    """One glyph per value (last `width` values), scaled to the max; zero is the lowest bar."""
    vals = list(values)[-width:] if width else list(values)
    if not vals:
        return ""
    hi = max(vals)
    if hi <= 0:
        return SPARK[0] * len(vals)
    return "".join(SPARK[0] if v <= 0 else SPARK[max(1, min(7, round(v / hi * 7)))] for v in vals)


def bar(fraction: float, width: int) -> str:
    """Solid/empty bar, e.g. bar(0.25, 8) == '██░░░░░░'. Fraction is clamped to 0..1."""
    if width <= 0:
        return ""
    f = max(0.0, min(1.0, fraction))
    n = round(f * width)
    if f > 0 and n == 0:
        n = 1
    return "█" * n + "░" * (width - n)


def gauge(used: int, capacity: int, width: int) -> str:
    """Bar plus 'used / capacity' label that fits exactly in `width` cells."""
    label = f" {used} / {capacity}"
    bw = max(0, width - len(label))
    return bar(used / capacity if capacity > 0 else 0.0, bw) + label


def duration(seconds: float) -> str:
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60:02d}s"
    if s < 86400:
        return f"{s // 3600}h{s % 3600 // 60:02d}m"
    return f"{s // 86400}d{s % 86400 // 3600:02d}h"


def wrap_tokens(tokens: list[str], width: int) -> list[str]:
    """Greedy wrap of chain tokens (keeps arrows attached to the line they start on)."""
    lines, cur = [], ""
    for t in tokens:
        cand = t if not cur else cur + " " + t
        if text_width(cand) <= width or not cur:
            cur = cand
        else:
            lines.append(cur)
            cur = t
    if cur:
        lines.append(cur)
    return [trunc(x, width) for x in lines]


def wrap_text(text: str, width: int) -> list[str]:
    return wrap_tokens(clean(text).split(), width) or [""]


def heartbeat_role(age: float | None) -> int:
    if age is None:
        return DIM
    return GREEN if age < 5 else AMBER if age < 20 else RED


def local_time(ts: str) -> str:
    from kavix.tui_model import parse_ts
    t = parse_ts(ts)
    return time.strftime("%H:%M:%S", time.localtime(t)) if t is not None else "--:--:--"


# ---------------------------------------------------------------- curses drawing
class Screen:
    def __init__(self, scr):
        self.scr = scr
        self.attrs: dict[int, int] = {}

    def setup_colors(self):
        if not curses.has_colors():
            return
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        if curses.COLORS >= 256:
            pal = {BRAND: 43, IPC: 141, AMBER: 214, RED: 203, GREEN: 114, DIM: 244, TEXT: 252, BORDER: 240, INFO: 75}
        else:
            pal = {BRAND: curses.COLOR_CYAN, IPC: curses.COLOR_MAGENTA, AMBER: curses.COLOR_YELLOW,
                   RED: curses.COLOR_RED, GREEN: curses.COLOR_GREEN, DIM: curses.COLOR_WHITE, TEXT: -1,
                   BORDER: curses.COLOR_WHITE, INFO: curses.COLOR_BLUE}
        for role, col in pal.items():
            try:
                curses.init_pair(role, col if col != -1 or bg == -1 else curses.COLOR_WHITE, bg)
                self.attrs[role] = curses.color_pair(role)
            except curses.error:
                pass
        if curses.COLORS < 256:
            self.attrs[DIM] = self.attrs.get(DIM, 0) | curses.A_DIM
            self.attrs[BORDER] = self.attrs.get(BORDER, 0) | curses.A_DIM

    def a(self, role: int, extra: int = 0) -> int:
        return self.attrs.get(role, 0) | extra

    def put(self, y: int, x: int, text, attr: int = 0, width: int | None = None) -> int:
        """Draw width-safe text; returns the x after it. Never raises on the screen edge."""
        h, w = self.scr.getmaxyx()
        if not (0 <= y < h and 0 <= x < w):
            return x
        room = w - x - (1 if y == h - 1 else 0)     # the bottom-right cell cannot be written
        if width is not None:
            room = min(room, width)
        t = trunc(text, room)
        try:
            self.scr.addstr(y, x, t, attr)
        except curses.error:
            pass
        return x + text_width(t)

    def box(self, y, x, h, w, title="", right="", heavy=False, role=BORDER, title_role=BRAND, right_attr=None):
        if h < 2 or w < 4:
            return
        tl, tr, bl, br, hz, vt = ("┏", "┓", "┗", "┛", "━", "┃") if heavy else ("╭", "╮", "╰", "╯", "─", "│")
        at = self.a(role)
        self.put(y, x, tl + hz * (w - 2) + tr, at)
        for i in range(1, h - 1):
            self.put(y + i, x, vt, at)
            self.put(y + i, x + w - 1, vt, at)
        self.put(y + h - 1, x, bl + hz * (w - 2) + br, at)
        if title:
            self.put(y, x + 1, f" {title} ", self.a(title_role, curses.A_BOLD), w - 3)
        if right:
            r = trunc(f" {right} ", max(0, w - 4 - text_width(title) - 3))
            if r:
                self.put(y, x + w - 1 - text_width(r) - 1, r, right_attr if right_attr is not None else self.a(DIM))

    def pill(self, y, x, sev: str) -> int:
        return self.put(y, x, f" {PILL.get(sev, sev[:4].upper()):<4} ", self.a(SEV_ROLE.get(sev, DIM), curses.A_REVERSE | curses.A_BOLD))

    def clear_rect(self, y, x, h, w):
        for i in range(h):
            self.put(y + i, x, " " * w)


class App:
    def __init__(self, scr, model: Model):
        self.s = Screen(scr)
        self.scr = scr
        self.m = model
        self.sel = 0
        self.modal: str | None = None          # None | "help" | "details"
        self.detail_pid: int | None = None

    # ---- layout pieces
    def draw(self):
        self.scr.erase()
        h, w = self.scr.getmaxyx()
        snap = self.m.snapshot()
        if h < MIN_H or w < MIN_W:
            msg = [f"Kavix Security Center needs at least {MIN_W}x{MIN_H}", f"this terminal is {w}x{h} — enlarge it",
                   "q quit"]
            for i, line in enumerate(msg):
                self.s.put(h // 2 - 1 + i, max(0, (w - text_width(line)) // 2), line, self.s.a(BRAND if i == 0 else DIM))
            return
        now = time.time()
        self.header(snap, w, now)
        self.tiles(snap, 3, w)
        rest = h - 7
        bot_h = max(10, rest * 45 // 100)
        mid_h = rest - bot_h
        fw = w * 58 // 100
        self.feed(snap, 6, 0, mid_h, fw, now)
        self.suspicious(snap, 6, fw, mid_h, w - fw)
        y2 = 6 + mid_h
        tw, cw = max(42, w * 40 // 100), w * 30 // 100
        self.threads(snap, y2, 0, bot_h, tw)
        self.cpu(snap, y2, tw, bot_h, cw)
        self.deadlock(snap, y2, tw + cw, bot_h, w - tw - cw, now)
        self.footer(h - 1, w)
        if self.modal == "help":
            self.help_box(h, w)
        elif self.modal == "details":
            self.details_box(snap, h, w)

    def header(self, snap: Snapshot, w: int, now: float):
        s = self.s
        alert = now < snap.alert_until
        role = RED if alert else BRAND
        s.box(0, 0, 3, w, "", heavy=True, role=role)
        x = s.put(0, 1, "━ ", s.a(role))
        x = s.put(0, x, "KAVIX", s.a(BRAND if not alert else RED, curses.A_BOLD | (curses.A_REVERSE if alert else 0)))
        s.put(0, x, " ━ security center ", s.a(role))
        right = f" {snap.host} · {time.strftime('%H:%M:%S')} "
        s.put(0, w - 2 - text_width(right), right, s.a(TEXT, curses.A_BOLD))
        pulse = curses.A_BOLD if int(now) % 2 == 0 else curses.A_DIM
        st = snap.status
        x = 2
        if snap.daemon_ok:
            x = s.put(1, x, "● ", s.a(GREEN, pulse))
            x = s.put(1, x, "DAEMON ", s.a(TEXT, curses.A_BOLD))
            x = s.put(1, x, f"active {duration(st.get('uptime_s', 0))}", s.a(GREEN))
            clamd = (st.get("engines") or {}).get("clamd", {}).get("state", "off")
            crole = GREEN if clamd == "ready" else AMBER if clamd == "loading" else RED
            x = s.put(1, x + 3, "● ", s.a(crole))
            x = s.put(1, x, "CLAMD ", s.a(TEXT, curses.A_BOLD))
            sig = st.get("signatures") or {}
            x = s.put(1, x, clamd + (f" · sigs {sig['date']}" if sig.get("date") else ""), s.a(crole))
            x = s.put(1, x + 3, "◉ ", s.a(BRAND))
            x = s.put(1, x, f"WATCHING {len(st.get('watched_dirs') or [])}", s.a(TEXT, curses.A_BOLD))
        else:
            x = s.put(1, x, "○ ", s.a(RED, pulse))
            x = s.put(1, x, "DAEMON ", s.a(TEXT, curses.A_BOLD))
            x = s.put(1, x, snap.daemon_error, s.a(RED, curses.A_BOLD))
        if snap.posture:
            sc, label = snap.posture
            prole = GREEN if sc >= 85 else AMBER if sc >= 60 else RED
            text = f"POSTURE {sc} {label}"
        else:
            prole, text = DIM, "POSTURE — run kavix audit"
        px = w - 3 - text_width(text)
        if px > x + 2:
            s.put(1, px, "POSTURE ", s.a(TEXT, curses.A_BOLD))
            s.put(1, px + 8, text[8:], s.a(prole, curses.A_BOLD))

    def tiles(self, snap: Snapshot, y: int, w: int):
        s = self.s
        st = snap.status.get("stats") or {}
        specs = [("FILES SCANNED", st.get("files_scanned"), TEXT), ("THREATS", st.get("threats"), RED),
                 ("PROCESS ALERTS", st.get("indicators"), AMBER), ("DEADLOCKS", st.get("deadlocks"), RED)]
        x = 0
        for title, val, hot in specs:
            small = max(w * 15 // 100, len(title) + 5)
            s.box(y, x, 3, small, title, role=BORDER)
            if not snap.daemon_ok or val is None:
                txt, at = "—", s.a(DIM)
            else:
                role = TEXT if hot == TEXT else (hot if val else GREEN)
                txt, at = str(val), s.a(role, curses.A_BOLD)
            s.put(y + 1, x + max(1, (small - text_width(txt)) // 2), txt, at, small - 2)
            x += small
        qw = w - x
        s.box(y, x, 3, qw, "SCAN QUEUE · bounded buffer", role=BORDER)
        if snap.daemon_ok:
            q = snap.status.get("queues") or {}
            used, cap = int(q.get("scan", 0)), int(q.get("scan_capacity", 256))
            frac = used / cap if cap else 0
            role = GREEN if frac < 0.5 else AMBER if frac < 0.8 else RED
            s.put(y + 1, x + 2, gauge(used, cap, qw - 4), s.a(role))
        else:
            s.put(y + 1, x + 2, "—", s.a(DIM))

    def feed(self, snap: Snapshot, y, x, h, w, now: float):
        s = self.s
        spark = sparkline(snap.spark, max(8, min(30, w - 34)))
        s.box(y, x, h, w, "THREAT FEED", right=f"events/min {spark}" if snap.daemon_ok else "",
              right_attr=s.a(BRAND))
        inner = w - 4
        if not snap.daemon_ok:
            s.put(y + 1, x + 2, UNAVAILABLE, s.a(RED), inner)
            return
        if not snap.feed:
            s.put(y + 1, x + 2, "✔ no events at severity low or above", s.a(GREEN), inner)
            return
        for i, ev in enumerate(snap.feed[: h - 2]):
            yy, x2 = y + 1 + i, x + 2
            sev = ev.get("severity", "info")
            fresh = ev.get("id") == snap.alert_id and now < snap.alert_until
            x2 = s.put(yy, x2, local_time(ev.get("ts", "")) + " ", s.a(DIM))
            x2 = s.pill(yy, x2, sev)
            icon = ICONS.get(str(ev.get("type", "")).split(".")[0], "·")
            x2 = s.put(yy, x2, f" {icon} ", s.a(SEV_ROLE.get(sev, DIM)))
            s.put(yy, x2, ev.get("summary", ""), s.a(TEXT, curses.A_BOLD if fresh else 0), x + w - 2 - x2)

    def suspicious(self, snap: Snapshot, y, x, h, w):
        s = self.s
        n = len(snap.suspicious)
        s.box(y, x, h, w, "SUSPICIOUS PROCESSES", right=f"{n} flagged" if snap.daemon_ok else "")
        inner = w - 4
        if not snap.daemon_ok:
            s.put(y + 1, x + 2, UNAVAILABLE, s.a(RED), inner)
            return
        s.put(y + 1, x + 2, pad(" PID", 8) + pad("NAME", 14) + pad("SEV", 7) + "RULES", s.a(DIM, curses.A_BOLD), inner)
        if not n:
            s.put(y + 2, x + 2, "✔ no heuristic indicators right now", s.a(GREEN), inner)
            return
        self.sel = max(0, min(self.sel, n - 1))
        rows = h - 3
        first = max(0, self.sel - rows + 1)
        for i, r in enumerate(snap.suspicious[first:first + rows]):
            idx = first + i
            yy = y + 2 + i
            chosen = idx == self.sel
            base = curses.A_REVERSE if chosen else 0
            xx = s.put(yy, x + 2, ("▸" if chosen else " ") + pad(r["pid"], 7), s.a(BRAND, base | curses.A_BOLD))
            xx = s.put(yy, xx, pad(r["comm"], 14), s.a(TEXT, base))
            xx = s.pill(yy, xx, r["severity"])
            xx = s.put(yy, xx, " ", s.a(TEXT, base))
            rules = " ".join(rule.split("-")[-1] for rule, _, _ in r["rules"])
            s.put(yy, xx, rules, s.a(SEV_ROLE.get(r["severity"], DIM), base), x + w - 2 - xx)

    def threads(self, snap: Snapshot, y, x, h, w):
        s = self.s
        s.box(y, x, h, w, "KAVIXD THREADS · scheduling")
        inner = w - 4
        if not snap.daemon_ok:
            s.put(y + 1, x + 2, UNAVAILABLE, s.a(RED), inner)
            return
        wide = inner >= 46
        hbw = 12 if wide else 7
        s.put(y + 1, x + 2, pad("THREAD", 14) + pad("POLICY", 7) + pad("HEARTBEAT", hbw + 2) + (" CPU time" if wide else "     CPU"),
              s.a(DIM, curses.A_BOLD), inner)
        ths = sorted(snap.status.get("threads") or [], key=lambda t: (not t["name"].startswith("kx-"), t["name"], t["tid"]))
        rows = h - 3
        show = ths if len(ths) <= rows else ths[: rows - 1]
        for i, t in enumerate(show):
            yy = y + 2 + i
            name = t.get("name", "?")
            nrole = IPC if "ipc" in name else TEXT
            xx = s.put(yy, x + 2, pad(name, 14), s.a(nrole))
            pol = t.get("policy", "?")
            xx = s.put(yy, xx, pad(pol, 7), s.a(AMBER if pol == "IDLE" else IPC if pol in ("FIFO", "RR") else DIM))
            age = t.get("heartbeat_age")
            xx = s.put(yy, xx, "● " if age is not None else "  ", s.a(heartbeat_role(age)))
            hb = "—" if age is None else f"{age:.1f}s ago" if wide else f"{age:.1f}s"
            xx = s.put(yy, xx, pad(hb, hbw), s.a(DIM))
            s.put(yy, xx, f"{t.get('cpu_s', 0):>7.2f}s", s.a(TEXT), x + w - 2 - xx)
        if len(show) < len(ths):
            s.put(y + h - 2, x + 2, f"+{len(ths) - len(show)} more threads", s.a(DIM), inner)

    def cpu(self, snap: Snapshot, y, x, h, w):
        s = self.s
        l1, l5, l15 = snap.load
        load = f"load {l1:.2f} {l5:.2f} {l15:.2f}"
        s.box(y, x, h, w, "CPU", right=load if len(load) + 12 <= w else f"load {l1:.2f}")
        inner = w - 4
        rows = h - 2
        cores = snap.cpu
        top_rows = len(snap.top) + 1 if rows - len(cores) >= 4 and snap.top else 0
        core_rows = rows - top_rows
        cols = 1 if len(cores) <= core_rows else 2
        colw = inner // cols
        per_col = -(-len(cores) // cols) if cores else 0
        shown = min(len(cores), core_rows * cols)
        for i in range(shown):
            col, row = divmod(i, per_col) if cols == 2 else (0, i)
            if row >= core_rows:
                continue
            pct = cores[i]
            role = GREEN if pct < 60 else AMBER if pct < 85 else RED
            label = f"cpu{i}"
            bw = max(3, colw - len(label) - 7)
            xx = s.put(y + 1 + row, x + 2 + col * colw, f"{label:<5}", s.a(DIM))
            xx = s.put(y + 1 + row, xx, bar(pct / 100, bw), s.a(role))
            s.put(y + 1 + row, xx, f"{pct:4.0f}%", s.a(TEXT))
        if shown < len(cores):
            s.put(y + h - 2, x + 2, f"+{len(cores) - shown} more cores", s.a(DIM), inner)
        if top_rows:
            ty = y + 1 + rows - top_rows
            s.put(ty, x + 2, "─ top processes " + "─" * max(0, inner - 16), s.a(BORDER), inner)
            for i, (pct, pid, comm) in enumerate(snap.top):
                s.put(ty + 1 + i, x + 2, f"{pct:5.1f}%  {pid:<7} {clean(comm)}", s.a(TEXT if pct < 80 else AMBER), inner)

    def deadlock(self, snap: Snapshot, y, x, h, w, now: float):
        s = self.s
        dl = snap.deadlock
        cycles = dl.get("cycles") or []
        s.box(y, x, h, w, "DEADLOCK MONITOR", role=RED if cycles else BORDER, title_role=RED if cycles else BRAND)
        inner = w - 4
        yy = y + 1
        last = y + h - 2
        if not cycles:
            s.put(yy, x + 2, "✔ no cycles", s.a(GREEN, curses.A_BOLD), inner)
            s.put(yy + 1, x + 2, f"{dl.get('locks', 0)} locks · {dl.get('blocked', 0)} waiting", s.a(TEXT), inner)
            ago = f"checked {duration(now - snap.deadlock_at)} ago" if snap.deadlock_at else "not checked yet"
            s.put(yy + 2, x + 2, ago, s.a(DIM), inner)
            s.put(yy + 4, x + 2, "wait-for graph of /proc/locks", s.a(DIM), inner)
            s.put(yy + 5, x + 2, "[d] check now", s.a(BRAND), inner)
            return
        for cy in cycles:
            if yy > last:
                break
            names = {p["pid"]: p.get("comm", "?") for p in cy.get("processes", [])}
            s.put(yy, x + 2, f"✖ DEADLOCK · {len(cy['pids'])} processes", s.a(RED, curses.A_BOLD), inner)
            yy += 1
            steps = cy.get("steps") or []
            toks = []
            for st in steps:
                toks += [f"{st['waiter']} {names.get(st['waiter'], '?')}", "──▶", os.path.basename(str(st["file"])), "──▶"]
            if steps:
                toks.append(f"{steps[0]['waiter']}")
            for line in wrap_tokens(toks, inner):
                if yy > last:
                    break
                s.put(yy, x + 2, line, s.a(RED), inner)
                yy += 1
            v = cy.get("victim")
            if v is not None and yy <= last:
                s.put(yy, x + 2, f"victim: PID {v} ({names.get(v, '?')})", s.a(AMBER, curses.A_BOLD), inner)
                yy += 1
            if v is not None and yy <= last:
                s.put(yy, x + 2, f"sudo kavix terminate {v}", s.a(AMBER), inner)
                yy += 1
            yy += 1

    def footer(self, y: int, w: int):
        s = self.s
        keys = [("q", "quit"), ("s", "scan Downloads"), ("d", "deadlock check"), ("a", "audit"),
                ("↑↓ Enter", "process details"), ("?", "help")]
        msg = self.m.message()
        full = sum(len(k) + len(label) + 5 for k, label in keys)
        if msg and full + len(msg) + 3 > w:        # narrow: the message wins, keys collapse to [?] help
            keys = [("?", "help")]
        x = 1
        for k, label in keys:
            x = s.put(y, x, f"[{k}]", s.a(BRAND, curses.A_BOLD))
            x = s.put(y, x, f" {label}  ", s.a(DIM))
        if msg:
            t = trunc(msg, w - x - 2)
            if t:
                s.put(y, w - 2 - text_width(t), t, s.a(AMBER, curses.A_BOLD))

    # ---- modal boxes
    def modal_box(self, h, w, bw, bh, title, role=BRAND) -> tuple[int, int]:
        bw, bh = min(bw, w - 4), min(bh, h - 2)
        y, x = (h - bh) // 2, (w - bw) // 2
        self.s.clear_rect(y, x, bh, bw)
        self.s.box(y, x, bh, bw, title, right="Esc close", heavy=True, role=role, title_role=role)
        return y, x

    def help_box(self, h, w):
        lines = [
            ("KEYS", BRAND), ("  q            quit", TEXT), ("  s            scan ~/Downloads (signature-based detection)", TEXT),
            ("  d            run the deadlock check now (/proc/locks wait-for graph)", TEXT),
            ("  a            run the read-only audit (firewall check is SKIP without sudo)", TEXT),
            ("  ↑ ↓  Enter   select a suspicious process and open its details", TEXT),
            ("  ?  Esc       this help / close a box", TEXT), ("", TEXT),
            ("HEURISTIC INDICATORS", BRAND)] + [(f"  {r}  {sev:<6} {text}", TEXT) for r, (sev, text) in RULES.items()] + [
            ("", TEXT), ("HEARTBEAT", BRAND), ("  ● < 5 s ok   ● < 20 s slow   ● ≥ 20 s stalled", TEXT), ("", TEXT),
            ("This dashboard is read-only. Acting on a process needs a human:", DIM),
            ("  sudo kavix terminate <pid>   ·   sudo kavix quarantine <event-id>", DIM)]
        y, x = self.modal_box(h, w, 90, len(lines) + 4, "HELP · Kavix Security Center")
        for i, (text, role) in enumerate(lines):
            at = self.s.a(role, curses.A_BOLD if role == BRAND else 0)
            if text.startswith("  ● < 5"):
                xx = self.s.put(y + 2 + i, x + 3, "  ● ", self.s.a(GREEN))
                xx = self.s.put(y + 2 + i, xx, "< 5 s ok   ", at)
                xx = self.s.put(y + 2 + i, xx, "● ", self.s.a(AMBER))
                xx = self.s.put(y + 2 + i, xx, "< 20 s slow   ", at)
                xx = self.s.put(y + 2 + i, xx, "● ", self.s.a(RED))
                self.s.put(y + 2 + i, xx, "≥ 20 s stalled", at)
                continue
            self.s.put(y + 2 + i, x + 3, text, at, min(90, w - 4) - 6)

    def details_box(self, snap: Snapshot, h, w):
        row = next((r for r in snap.suspicious if r["pid"] == self.detail_pid), None)
        d = snap.details.get(self.detail_pid or -1, {"pid": self.detail_pid, "gone": row is None})
        bw = min(96, w - 4)
        iw = bw - 6
        lines: list[tuple[str, int]] = []
        if d.get("gone"):
            lines.append((f"process {self.detail_pid} has exited", DIM))
        else:
            lines += [(f"PID      {d['pid']}", TEXT), (f"Name     {d.get('comm', '?')}", TEXT),
                      (f"User     {d.get('user', '?')}", TEXT),
                      (f"State    {d.get('state', '?')} · {d.get('threads', '?')} thread(s)", TEXT),
                      (f"Exe      {d.get('exe') or '?'}" + (" (deleted)" if d.get("exe_deleted") else ""),
                       RED if d.get("exe_deleted") else TEXT),
                      (f"Cmdline  {d.get('cmd', '')}", DIM)]
            chain = " ◂ ".join(f"{p} {c}" for p, c in d.get("chain", []))
            lines.append((f"Parents  {chain or '—'}", DIM))
        if row:
            lines.append(("", TEXT))
            lines.append(("RULES", BRAND))
            for rule, sev, msg in row["rules"]:
                first = True
                for part in wrap_text(f"{rule} {sev.upper():<6} {msg}", iw - 2):
                    lines.append((("  " if first else "    ") + part, SEV_ROLE.get(sev, TEXT)))
                    first = False
        lines += [("", TEXT), (f"To act (typed confirmation): sudo kavix terminate {self.detail_pid}", AMBER)]
        title = f"PROCESS {self.detail_pid}" + (f" · {row['comm']}" if row else "")
        y, x = self.modal_box(h, w, bw, len(lines) + 4, title, role=SEV_ROLE.get(row["severity"], BRAND) if row else BRAND)
        for i, (text, role) in enumerate(lines[: h - 6]):
            self.s.put(y + 2 + i, x + 3, text, self.s.a(role, curses.A_BOLD if role == BRAND else 0), iw)

    # ---- input
    def key(self, k: int) -> bool:
        """Handle one key; returns False to quit."""
        if k == ord("q") or k == ord("Q"):
            return False
        if k == 27:
            self.modal = None
            return True
        if k == ord("?"):
            self.modal = None if self.modal == "help" else "help"
            return True
        snap = self.m.snapshot()
        if k in (curses.KEY_UP, ord("k")):
            self.sel = max(0, self.sel - 1)
        elif k in (curses.KEY_DOWN, ord("j")):
            self.sel = min(max(0, len(snap.suspicious) - 1), self.sel + 1)
        elif k in (curses.KEY_ENTER, 10, 13):
            if self.modal == "details":
                self.modal = None
            elif snap.suspicious:
                self.detail_pid = snap.suspicious[min(self.sel, len(snap.suspicious) - 1)]["pid"]
                self.modal = "details"
        elif k == ord("d"):
            self.m.request_deadlock_check()
        elif k == ord("a"):
            self.m.run_audit()
        elif k == ord("s"):
            self.m.scan_downloads()
        return True


def _main(scr, cfg: dict):
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    app = App(scr, None)  # type: ignore[arg-type]
    app.s.setup_colors()
    m = Model(cfg)
    app.m = m
    scr.timeout(250)
    scr.keypad(True)
    try:
        while True:
            app.draw()
            scr.refresh()
            k = scr.getch()
            if k == -1 or k == curses.KEY_RESIZE:
                continue
            if not app.key(k):
                return
    finally:
        m.stop()


def run(cfg: dict):
    os.environ.setdefault("ESCDELAY", "25")      # Esc closes boxes without a one-second lag
    curses.wrapper(_main, cfg)
