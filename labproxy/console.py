"""Small terminal helpers. Output stays plain when stdout is not a terminal."""

from __future__ import annotations

import sys
import threading

_LOCK = threading.Lock()

WARNING = """\
LabProxy — lab / owned systems only

This tool logs, pauses, edits, and drops HTTP traffic that a client sends
to it. Use it only on systems and networks you own or are allowed to test.
It listens on loopback and does not redirect anyone else's traffic.
"""


def _paint(text: str, code: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def emit(text: str = "") -> None:
    with _LOCK:
        print(text, flush=True)


def warn_once() -> None:
    """Print the lab-use warning at most once per process."""
    if getattr(warn_once, "done", False):
        return
    setattr(warn_once, "done", True)
    emit(_paint(WARNING.rstrip(), "1"))
    emit("")


def request_line(flow_id: int, method: str, host: str, path: str, note: str = "") -> None:
    head = f"#{flow_id:04d}  {method:<7} {host}{path}"
    if note:
        emit(f"{head}\n       {note}")
    else:
        emit(head)


def status_line(flow_id: int, text: str, tone: str = "0") -> None:
    emit(_paint(f"#{flow_id:04d}  {text}", tone))


def detail(text: str) -> None:
    emit(f"       {text}")
