"""Parse operator commands for a paused request.

    a 12                         forward it
    d 12                         drop it
    e 12 header Name: Value      set one request header, stay paused
    e 12 path /new               replace the path, stay paused
    e 12 body {"ok": true}       replace the body, stay paused
    help                         show the commands
"""

from __future__ import annotations

import re
from dataclasses import dataclass

HELP = (
    "commands   a <id> allow | d <id> drop | "
    "e <id> header Name: Value | e <id> path /new | e <id> body text | help"
)

_HELP = re.compile(r"^(help|\?|h)$", re.IGNORECASE)
_ALLOW = re.compile(r"^a(?:llow)?\s+#?(\d+)$", re.IGNORECASE)
_DROP = re.compile(r"^d(?:rop)?\s+#?(\d+)$", re.IGNORECASE)
_EDIT = re.compile(
    r"^e(?:dit)?\s+#?(\d+)\s+(header|path|body)\s+([\s\S]+)$",
    re.IGNORECASE,
)


class CommandError(Exception):
    pass


@dataclass(frozen=True)
class Edit:
    kind: str
    name: str = ""
    value: str = ""


@dataclass(frozen=True)
class Decision:
    action: str
    flow_id: int = 0
    edit: Edit | None = None


def parse_command(line: str) -> Decision | None:
    text = line.strip()
    if not text:
        return None
    if _HELP.match(text):
        return Decision("help")

    allow = _ALLOW.match(text)
    if allow:
        return Decision("allow", int(allow.group(1)))

    drop = _DROP.match(text)
    if drop:
        return Decision("drop", int(drop.group(1)))

    edit = _EDIT.match(text)
    if edit:
        flow_id = int(edit.group(1))
        kind = edit.group(2).lower()
        rest = edit.group(3)
        return Decision("edit", flow_id, _parse_edit(kind, rest))

    raise CommandError("unrecognized command. Type help.")


def _parse_edit(kind: str, rest: str) -> Edit:
    if kind == "header":
        if ":" not in rest:
            raise CommandError("header edit needs Name: Value")
        name, value = rest.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not name:
            raise CommandError("header name is empty")
        return Edit("header", name, value)
    if kind == "path":
        path = rest.strip()
        if not path:
            raise CommandError("path is empty")
        if not path.startswith("/"):
            path = "/" + path
        return Edit("path", value=path)
    if kind == "body":
        return Edit("body", value=rest)
    raise CommandError(f"unknown edit {kind}")
