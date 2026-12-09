"""Deadlock detection on live processes: /proc/locks -> wait-for graph -> DFS cycle detection."""
from __future__ import annotations

import os
from collections import defaultdict
from dataclasses import dataclass

from kavix import procfs


@dataclass
class Edge:
    waiter: int
    holder: int
    file_id: tuple[str, int]


def build_graph(locks: list[procfs.Lock]) -> tuple[list[Edge], dict[int, set[int]]]:
    holders = defaultdict(set)
    for lk in locks:
        if not lk.blocked and lk.pid > 0:
            holders[lk.file_id].add(lk.pid)
    edges, graph = [], defaultdict(set)
    for lk in locks:
        if lk.blocked and lk.pid > 0:
            for h in sorted(holders.get(lk.file_id, ())):
                if h != lk.pid:
                    edges.append(Edge(lk.pid, h, lk.file_id))
                    graph[lk.pid].add(h)
    return edges, graph


def find_cycles(graph: dict[int, set[int]]) -> list[list[int]]:
    """Iterative DFS with white/grey/black colouring; every back edge closes a cycle."""
    WHITE, GREY, BLACK = 0, 1, 2
    color = defaultdict(int)
    found = set()
    cycles = []
    for start in sorted(graph):
        if color[start] != WHITE:
            continue
        stack = [(start, iter(sorted(graph.get(start, ()))))]
        path = [start]
        color[start] = GREY
        while stack:
            node, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                color[node] = BLACK
                stack.pop()
                path.pop()
                continue
            if color[nxt] == WHITE:
                color[nxt] = GREY
                stack.append((nxt, iter(sorted(graph.get(nxt, ())))))
                path.append(nxt)
            elif color[nxt] == GREY:
                cyc = path[path.index(nxt):]
                i = cyc.index(min(cyc))
                norm = tuple(cyc[i:] + cyc[:i])
                if norm not in found:
                    found.add(norm)
                    cycles.append(list(norm))
    return cycles


def resolve_paths(pids: set[int], file_ids: set[tuple[str, int]]) -> dict[tuple[str, int], str]:
    out = {}
    for pid in pids:
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                st = os.stat(f"/proc/{pid}/fd/{fd}")
                key = (f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}", st.st_ino)
                if key in file_ids and key not in out:
                    out[key] = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
    return out


def analyze(text: str | None = None) -> dict:
    if text is None:
        text = procfs.read_text("/proc/locks") or ""
    locks = procfs.parse_locks(text)
    edges, graph = build_graph(locks)
    cycles = find_cycles(graph)
    involved = {pid for c in cycles for pid in c}
    procs = {pid: procfs.read_proc(pid) for pid in involved}
    files = resolve_paths(involved, {e.file_id for e in edges})
    report_cycles = []
    for cyc in cycles:
        steps = []
        for i, w in enumerate(cyc):
            h = cyc[(i + 1) % len(cyc)]
            fid = next((e.file_id for e in edges if e.waiter == w and e.holder == h), None)
            steps.append({"waiter": w, "holder": h, "file": files.get(fid, f"inode {fid[1]} on dev {fid[0]}" if fid else "?")})
        info = []
        for pid in cyc:
            p = procs.get(pid)
            info.append({"pid": pid, "comm": p.comm if p else "?", "state": p.state if p else "?",
                         "cpu_ticks": p.cpu_ticks if p else 0, "starttime": p.starttime if p else 0})
        victim = sorted(info, key=lambda x: (x["cpu_ticks"], -x["starttime"]))[0]["pid"]
        held = {lk.pid for lk in locks if not lk.blocked}
        waiting = {lk.pid for lk in locks if lk.blocked}
        modes = {lk.mode for lk in locks if lk.pid in cyc}
        coffman = {
            "mutual_exclusion": "WRITE" in modes,
            "hold_and_wait": all(pid in held and pid in waiting for pid in cyc),
            "no_preemption": True,      # the kernel never revokes an advisory file lock
            "circular_wait": True,
        }
        report_cycles.append({"pids": cyc, "steps": steps, "processes": info, "victim": victim, "coffman": coffman,
                              "key": sorted((x["pid"], x["starttime"]) for x in info)})
    return {"locks": len(locks), "blocked": sum(1 for lk in locks if lk.blocked),
            "edges": [{"waiter": e.waiter, "holder": e.holder} for e in edges], "cycles": report_cycles}


def render(report: dict, c=lambda s, *a: s) -> str:
    if not report["cycles"]:
        return (c("No deadlock", "green", "bold") +
                f" — {report['locks']} file locks, {report['blocked']} waiting, no cycle in the wait-for graph.")
    out = []
    for cy in report["cycles"]:
        names = {p["pid"]: p["comm"] for p in cy["processes"]}
        out.append(c(f"DEADLOCK DETECTED — cycle of {len(cy['pids'])} processes", "red", "bold"))
        for s in cy["steps"]:
            out.append(f"  PID {s['waiter']:<7} {names.get(s['waiter'], '?'):<16} ──waits for──▶  {s['file']}  "
                       f"──held by──▶  PID {s['holder']}")
        ck = cy["coffman"]
        mark = lambda b: c("✔", "green") if b else c("✘", "red")
        out.append(f"  Coffman: mutual-exclusion {mark(ck['mutual_exclusion'])}  hold-and-wait {mark(ck['hold_and_wait'])}  "
                   f"no-preemption {mark(ck['no_preemption'])}  circular-wait {mark(ck['circular_wait'])}")
        out.append("  Suggested victim: " + c(f"PID {cy['victim']}", "yellow", "bold") +
                   f" (least CPU time used) → sudo kavix terminate {cy['victim']}")
        out.append("")
    return "\n".join(out).rstrip()


def to_dot(report: dict) -> str:
    lines = ["digraph waitfor {", "  rankdir=LR; node [shape=box, style=rounded];"]
    for cy in report["cycles"]:
        names = {p["pid"]: p["comm"] for p in cy["processes"]}
        for s in cy["steps"]:
            lines.append(f'  "{s["waiter"]} {names.get(s["waiter"], "")}" -> "{s["holder"]} {names.get(s["holder"], "")}" '
                         f'[label="{os.path.basename(str(s["file"]))}", color=red];')
    lines.append("}")
    return "\n".join(lines)
