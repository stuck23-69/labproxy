"""Append request and response records to labproxy_history.jsonl."""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any


class History:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def write(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, default=str)
        try:
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
        except OSError as exc:
            # The proxy keeps running if the lab folder is not writable.
            from labproxy.console import detail

            detail(f"history write failed: {exc}")


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def body_preview(content: bytes | None, content_type: str, limit: int) -> str:
    if not content:
        return ""
    kind = content_type.lower()
    if kind.startswith("image/") or "octet-stream" in kind or b"\x00" in content[:512]:
        return f"<binary {len(content)} bytes>"
    if limit <= 0:
        return f"<{len(content)} bytes>"
    text = content.decode("utf-8", "replace")
    if len(text) <= limit:
        return text
    return text[:limit] + f"... <truncated {len(text) - limit} chars>"


def header_map(headers: Any, limit: int = 512) -> dict[str, str]:
    items = _header_items(headers)
    mapped: dict[str, str] = {}
    for name, value in items:
        shown = value if len(value) <= limit else value[:limit] + "...<truncated>"
        if name in mapped:
            mapped[name] = mapped[name] + ", " + shown
        else:
            mapped[name] = shown
    return mapped


def _header_items(headers: Any) -> list[tuple[str, str]]:
    try:
        pairs = list(headers.items(multi=True))
    except TypeError:
        pairs = list(headers.items())
    return [(str(name), str(value)) for name, value in pairs]
