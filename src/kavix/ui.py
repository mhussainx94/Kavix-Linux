"""Terminal output helpers: colours (off for pipes / NO_COLOR), tables, banner."""
from __future__ import annotations

import os
import re
import sys

_CODES = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36",
          "grey": "90", "bold": "1", "dim": "2", "teal": "38;5;43"}
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
SEV_COLOR = {"info": "grey", "low": "cyan", "medium": "yellow", "high": "red", "critical": "magenta"}
STATE_COLOR = {"R": "green", "D": "yellow", "Z": "red", "T": "magenta", "t": "magenta"}


def color_on() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def c(text, *styles: str) -> str:
    text = str(text)
    if not styles or not color_on():
        return text
    return "\x1b[" + ";".join(_CODES[s] for s in styles if s in _CODES) + "m" + text + "\x1b[0m"


def vlen(s: str) -> int:
    return len(_ANSI.sub("", s))


def table(rows: list[list], headers: list[str]) -> str:
    rows = [[str(x) for x in r] for r in rows]
    widths = [vlen(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], vlen(cell))
    def fmt(r):
        return "  ".join(cell + " " * (widths[i] - vlen(cell)) for i, cell in enumerate(r)).rstrip()
    out = [c(fmt(headers), "bold"), c("  ".join("─" * w for w in widths), "grey")]
    out += [fmt(r) for r in rows]
    return "\n".join(out)


BANNER = r"""
 ██╗  ██╗ █████╗ ██╗   ██╗██╗██╗  ██╗
 ██║ ██╔╝██╔══██╗██║   ██║██║╚██╗██╔╝
 █████╔╝ ███████║██║   ██║██║ ╚███╔╝
 ██╔═██╗ ██╔══██║╚██╗ ██╔╝██║ ██╔██╗
 ██║  ██╗██║  ██║ ╚████╔╝ ██║██╔╝ ██╗
 ╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝╚═╝  ╚═╝"""


def banner() -> str:
    return c(BANNER, "teal", "bold") + "\n " + c("OS-level defence for Kali", "grey") + "\n"


def sev(s: str) -> str:
    return c(s.upper(), SEV_COLOR.get(s, "grey"), "bold")


def ok(msg): print(c("✔ ", "green") + msg)
def warn(msg): print(c("! ", "yellow") + msg, file=sys.stderr)
def err(msg): print(c("✖ ", "red") + msg, file=sys.stderr)


def human_bytes(n) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024


def confirm(expected: str, prompt: str) -> bool:
    try:
        answer = input(c(prompt, "yellow") + f" Type {c(expected, 'bold')} to confirm: ")
    except EOFError:
        return False
    return answer.strip() == expected
