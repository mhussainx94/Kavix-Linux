"""CPU-scheduling inspector."""
from __future__ import annotations

import os
from collections import Counter

from kavix import procfs


def kernel_scheduler_note() -> str:
    rel = os.uname().release
    try:
        major, minor = (int(x) for x in rel.split(".")[:2])
        eevdf = (major, minor) >= (6, 6)
    except ValueError:
        eevdf = False
    return f"Linux {rel} — fair class uses {'EEVDF (since 6.6)' if eevdf else 'CFS'}"


def system_view() -> dict:
    stat = {}
    for line in (procfs.read_text("/proc/stat") or "").splitlines():
        k, _, v = line.partition(" ")
        if k in ("procs_running", "procs_blocked", "ctxt", "processes"):
            stat[k] = int(v.strip())
    policies = Counter()
    for pid in procfs.list_pids():
        p = procfs.read_proc(pid, full=False)
        if p:
            policies[procfs.POLICY_NAMES.get(p.policy, str(p.policy))] += 1
    return {"kernel": kernel_scheduler_note(), "cpus": os.cpu_count(), "loadavg": os.getloadavg(),
            **stat, "policies": dict(policies)}


def process_view(pid: int) -> dict:
    p = procfs.read_proc(pid)
    if not p:
        raise ProcessLookupError(pid)
    st = procfs.read_status(pid)
    try:
        aff = sorted(os.sched_getaffinity(pid))
    except OSError:
        aff = []
    vol = int(st.get("voluntary_ctxt_switches", 0))
    nonvol = int(st.get("nonvoluntary_ctxt_switches", 0))
    sched_extra = {}
    for line in (procfs.read_text(f"/proc/{pid}/sched") or "").splitlines():
        if ":" in line:
            k, v = (x.strip() for x in line.split(":", 1))
            if k in ("se.sum_exec_runtime", "nr_switches", "nr_voluntary_switches", "nr_involuntary_switches",
                     "se.vruntime", "prio"):
                sched_extra[k] = v
    hint = "I/O-bound (mostly waits)" if vol > 3 * max(1, nonvol) else ("CPU-bound (often preempted)" if nonvol > vol else "mixed")
    return {"pid": pid, "comm": p.comm, "policy": procfs.POLICY_NAMES.get(p.policy, str(p.policy)), "nice": p.nice,
            "priority": p.priority, "rt_priority": p.rt_priority, "affinity": aff, "last_cpu": p.processor,
            "cpu_time_s": p.cpu_ticks / procfs.CLK_TCK, "voluntary_switches": vol, "involuntary_switches": nonvol,
            "behaviour": hint, "sched": sched_extra, "threads": procfs.list_tasks(pid)}
