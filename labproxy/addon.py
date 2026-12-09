"""mitmproxy addon: log, apply rules, and pause matching requests.

Operator commands are read from stdin so the proxy loop stays free:

    a <id>                         allow
    d <id>                         drop
    e <id> header Name: Value      set a request header
    e <id> path /new               replace the path
    e <id> body text               replace the body
"""

from __future__ import annotations

import asyncio
import sys
import threading
from typing import Any

from mitmproxy import http
from mitmproxy.flow import Error

from labproxy import commands
from labproxy.ai import interesting, schedule_note, summarize
from labproxy.config import Config
from labproxy.console import detail, emit, request_line, status_line, warn_once
from labproxy.history import History, body_preview, header_map, now
from labproxy.rules import headers_for, host_dropped, path_intercepted

_ID_LOCK = threading.Lock()
_NEXT_ID = 0


def next_id() -> int:
    global _NEXT_ID
    with _ID_LOCK:
        _NEXT_ID += 1
        return _NEXT_ID


class LabProxy:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.history = History(config.history_file)
        self._held: dict[int, http.HTTPFlow] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._reader: threading.Thread | None = None
        self._accept_commands = True

    def load(self, loader) -> None:
        warn_once()

    def running(self) -> None:
        self._loop = asyncio.get_running_loop()
        paths = ", ".join(self.config.intercept_paths) or "(none)"
        hosts = ", ".join(self.config.drop_hosts) or "(none)"
        emit(f"listening  {self.config.listen_host}:{self.config.listen_port}")
        emit(f"history    {self.config.history_file}")
        emit(f"intercept  {paths}")
        emit(f"drop hosts {hosts}")
        emit(f"ai note    {'on' if self.config.ai_note else 'off'}")
        emit(commands.HELP)
        self._reader = threading.Thread(target=self._read_commands, name="labproxy-commands", daemon=True)
        self._reader.start()

    def request(self, flow: http.HTTPFlow) -> None:
        try:
            self._on_request(flow)
        except Exception as exc:
            detail(f"request hook failed: {exc}; forwarding unchanged")

    def _on_request(self, flow: http.HTTPFlow) -> None:
        flow_id = next_id()
        flow.metadata["labproxy_id"] = flow_id
        host = flow.request.pretty_host
        path = flow.request.path or "/"
        method = flow.request.method

        for name, value in headers_for(host, self.config.replace_headers):
            flow.request.headers[name] = value

        if host_dropped(host, self.config.drop_hosts):
            flow.metadata["labproxy_action"] = "dropped"
            flow.response = http.Response.make(
                403,
                b"LabProxy dropped this host by rule.\n",
                {"Content-Type": "text/plain; charset=utf-8"},
            )
            self._record_request(flow, "dropped")
            request_line(flow_id, method, host, path.split("?", 1)[0], "dropped host")
            return

        if path_intercepted(path, self.config.intercept_paths) and self._accept_commands:
            flow.metadata["labproxy_action"] = "paused"
            self._record_request(flow, "paused")
            self._held[flow_id] = flow
            flow.intercept()
            request_line(
                flow_id,
                method,
                host,
                path.split("?", 1)[0],
                f"paused — a {flow_id} | d {flow_id} | e {flow_id} header Name: Value",
            )
            return

        if path_intercepted(path, self.config.intercept_paths):
            flow.metadata["labproxy_action"] = "logged"
            self._record_request(flow, "logged")
            request_line(flow_id, method, host, path.split("?", 1)[0], "intercept skipped, no command input")
            return

        flow.metadata["labproxy_action"] = "logged"
        self._record_request(flow, "logged")
        request_line(flow_id, method, host, path.split("?", 1)[0])

    def response(self, flow: http.HTTPFlow) -> None:
        flow_id = flow.metadata.get("labproxy_id")
        if not isinstance(flow_id, int) or flow.response is None:
            return
        self._record_response(flow)
        if flow.metadata.get("labproxy_action") == "dropped":
            return
        size = len(flow.response.raw_content or flow.response.content or b"")
        status_line(flow_id, f"{flow.response.status_code:<7} {size} B", "32")
        self._maybe_note(flow)

    def error(self, flow: http.HTTPFlow) -> None:
        flow_id = flow.metadata.get("labproxy_id")
        if not isinstance(flow_id, int):
            return
        message = flow.error.msg if flow.error else "error"
        self.history.write(
            {
                "id": flow_id,
                "time": now(),
                "phase": "error",
                "action": flow.metadata.get("labproxy_action", "error"),
                "error": message,
                "url": flow.request.pretty_url,
            }
        )
        if flow.metadata.get("labproxy_action") == "dropped":
            return
        status_line(flow_id, f"error  {message}", "31")

    def _read_commands(self) -> None:
        try:
            while True:
                line = sys.stdin.readline()
                if line == "":
                    self._accept_commands = False
                    detail("command input closed; paused requests will be allowed")
                    loop = self._loop
                    if loop is not None and not loop.is_closed():
                        loop.call_soon_threadsafe(self._release_all)
                    return
                try:
                    decision = commands.parse_command(line)
                except commands.CommandError as exc:
                    detail(str(exc))
                    continue
                if decision is None:
                    continue
                if decision.action == "help":
                    emit(commands.HELP)
                    continue
                loop = self._loop
                if loop is None or loop.is_closed():
                    return
                loop.call_soon_threadsafe(self._apply, decision)
        except Exception as exc:
            self._accept_commands = False
            detail(f"command reader stopped: {exc}")

    def _release_all(self) -> None:
        for flow_id, flow in list(self._held.items()):
            flow.metadata["labproxy_action"] = "allowed"
            flow.resume()
            self._record_decision(flow_id, "allowed")
            status_line(flow_id, "allowed (command input closed)", "33")
        self._held.clear()

    def _apply(self, decision: commands.Decision) -> None:
        flow = self._held.get(decision.flow_id)
        if flow is None:
            detail(f"no paused request #{decision.flow_id:04d}")
            return
        if decision.action == "allow":
            flow.metadata["labproxy_action"] = "allowed"
            self._held.pop(decision.flow_id, None)
            flow.resume()
            self._record_decision(decision.flow_id, "allowed")
            status_line(decision.flow_id, "allowed", "32")
            return
        if decision.action == "drop":
            flow.metadata["labproxy_action"] = "dropped"
            self._held.pop(decision.flow_id, None)
            flow.error = Error(Error.KILLED_MESSAGE)
            flow.live = False
            flow.resume()
            self._record_decision(decision.flow_id, "dropped")
            status_line(decision.flow_id, "dropped", "31")
            return
        if decision.action == "edit" and decision.edit is not None:
            self._edit(flow, decision.flow_id, decision.edit)
            return
        detail("unrecognized command. Type help.")

    def _edit(self, flow: http.HTTPFlow, flow_id: int, edit: commands.Edit) -> None:
        if edit.kind == "header":
            flow.request.headers[edit.name] = edit.value
            label = f"edited header {edit.name}"
        elif edit.kind == "path":
            flow.request.path = edit.value
            label = f"edited path {edit.value}"
        else:
            flow.request.text = edit.value
            label = "edited body"
        flow.metadata["labproxy_action"] = "edited"
        self._record_decision(flow_id, "edited", {"edit": edit.kind, "name": edit.name, "value": edit.value})
        status_line(flow_id, label, "33")
        detail("still paused")

    def _record_request(self, flow: http.HTTPFlow, action: str) -> None:
        content, content_type = _body(flow.request)
        self.history.write(
            {
                "id": flow.metadata.get("labproxy_id"),
                "time": now(),
                "phase": "request",
                "action": action,
                "method": flow.request.method,
                "scheme": flow.request.scheme,
                "host": flow.request.pretty_host,
                "path": flow.request.path,
                "url": flow.request.pretty_url,
                "request_headers": header_map(flow.request.headers),
                "request_body": body_preview(content, content_type, self.config.max_body_chars),
            }
        )

    def _record_response(self, flow: http.HTTPFlow) -> None:
        assert flow.response is not None
        content, content_type = _body(flow.response)
        self.history.write(
            {
                "id": flow.metadata.get("labproxy_id"),
                "time": now(),
                "phase": "response",
                "action": flow.metadata.get("labproxy_action", "logged"),
                "method": flow.request.method,
                "url": flow.request.pretty_url,
                "status": flow.response.status_code,
                "response_headers": header_map(flow.response.headers),
                "response_body": body_preview(content, content_type, self.config.max_body_chars),
            }
        )

    def _record_decision(self, flow_id: int, action: str, extra: dict[str, Any] | None = None) -> None:
        record: dict[str, Any] = {
            "id": flow_id,
            "time": now(),
            "phase": "decision",
            "action": action,
        }
        if extra:
            record.update(extra)
        self.history.write(record)

    def _maybe_note(self, flow: http.HTTPFlow) -> None:
        if not self.config.ai_note or flow.response is None:
            return
        path = (flow.request.path or "/").split("?", 1)[0]
        if not interesting(flow.request.method, path, flow.response.status_code, self.config.intercept_paths):
            return
        content, content_type = _body(flow.response)
        summary = summarize(
            flow.request.method,
            flow.request.pretty_host,
            path,
            flow.response.status_code,
            content_type,
            body_preview(content, content_type, min(400, self.config.max_body_chars)),
        )
        flow_id = flow.metadata.get("labproxy_id")
        if not isinstance(flow_id, int):
            return
        schedule_note(
            flow_id,
            summary,
            self.config.ollama_url,
            self.config.ollama_model,
            self._on_note,
        )

    def _on_note(self, flow_id: int, text: str) -> None:
        self.history.write({"id": flow_id, "time": now(), "phase": "note", "note": text})
        status_line(flow_id, f"note  {text}", "36")


def _body(message: http.Message) -> tuple[bytes, str]:
    try:
        content = message.content
    except (ValueError, UnicodeError):
        content = message.raw_content
    if content is None:
        content = b""
    return content, message.headers.get("content-type", "")
