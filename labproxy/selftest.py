"""Checks that do not open a port or send traffic."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from labproxy.ai import build_prompt, interesting, summarize
from labproxy.commands import CommandError, parse_command
from labproxy.config import ConfigError, load_config
from labproxy.history import History, body_preview
from labproxy.rules import headers_for, host_dropped, path_intercepted
from labproxy.config import HeaderRule


def run() -> int:
    checks = (
        _rules,
        _commands,
        _history,
        _config,
        _notes,
    )
    for check in checks:
        check()
    print("LabProxy self-test passed")
    return 0


def _rules() -> None:
    paths = ("/login", "/api/")
    assert path_intercepted("/login", paths)
    assert path_intercepted("/login/next", paths)
    assert path_intercepted("/login?next=1", paths)
    assert not path_intercepted("/login2", paths)
    assert path_intercepted("/api", paths)
    assert path_intercepted("/api/v1", paths)
    assert not path_intercepted("/apiv1", paths)
    assert not path_intercepted("/", paths)

    assert host_dropped("blocked.lab", ("blocked.lab",))
    assert host_dropped("Blocked.Lab.", ("blocked.lab",))
    assert not host_dropped("notblocked.lab", ("blocked.lab",))
    assert host_dropped("a.blocked.lab", (".blocked.lab",))
    assert not host_dropped("ablocked.lab", (".blocked.lab",))

    rules = (
        HeaderRule("X-LabProxy", "1"),
        HeaderRule("X-Only", "yes", host="app.lab"),
    )
    applied = headers_for("app.lab", rules)
    assert applied == [("X-LabProxy", "1"), ("X-Only", "yes")]
    assert headers_for("other.lab", rules) == [("X-LabProxy", "1")]


def _commands() -> None:
    allow = parse_command("a 12")
    assert allow is not None and allow.action == "allow" and allow.flow_id == 12
    allow_hash = parse_command("allow #0012")
    assert allow_hash is not None and allow_hash.flow_id == 12
    drop = parse_command("d 3")
    assert drop is not None and drop.action == "drop"
    header = parse_command("e 4 header X-Test: hello lab")
    assert header is not None and header.edit is not None
    assert header.edit.name == "X-Test" and header.edit.value == "hello lab"
    path = parse_command("e 4 path login")
    assert path is not None and path.edit is not None and path.edit.value == "/login"
    body = parse_command('e 4 body {"ok": true}')
    assert body is not None and body.edit is not None and body.edit.value == '{"ok": true}'
    assert parse_command("  ") is None
    assert parse_command("help").action == "help"  # type: ignore[union-attr]
    try:
        parse_command("e 4 header NoColon")
    except CommandError:
        pass
    else:
        raise AssertionError("header edit without a colon should fail")
    try:
        parse_command("nope")
    except CommandError:
        pass
    else:
        raise AssertionError("unknown command should fail")


def _history() -> None:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "labproxy_history.jsonl"
        history = History(path)
        history.write({"id": 1, "phase": "request", "path": "/login"})
        record = json.loads(path.read_text(encoding="utf-8"))
        assert record["id"] == 1
    assert body_preview(b"abc", "text/plain", 2) == "ab... <truncated 1 chars>"
    assert body_preview(b"\x00\x01", "application/octet-stream", 10).startswith("<binary ")


def _config() -> None:
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        good = root / "config.json"
        good.write_text(
            json.dumps(
                {
                    "listen_host": "localhost",
                    "listen_port": 8081,
                    "intercept_paths": ["/login"],
                    "drop_hosts": ["blocked.lab"],
                    "replace_headers": [{"name": "X-LabProxy", "value": "1", "host": "app.lab"}],
                    "ai_note": True,
                }
            ),
            encoding="utf-8",
        )
        loaded = load_config(good)
        assert loaded.listen_host == "127.0.0.1"
        assert loaded.listen_port == 8081
        assert loaded.ai_note is True
        assert loaded.replace_headers[0].host == "app.lab"

        for broken, needle in (
            ({"listen_host": "0.0.0.0"}, "listen_host"),
            ({"ai_note": "yes"}, "ai_note"),
            ({"ollama_url": "http://example.com/api/generate"}, "ollama_url"),
            ({"extra": True}, "unknown"),
        ):
            path = root / f"{needle}.json"
            path.write_text(json.dumps(broken), encoding="utf-8")
            try:
                load_config(path)
            except ConfigError as exc:
                assert needle in str(exc)
            else:
                raise AssertionError(f"{needle} should be rejected")


def _notes() -> None:
    assert interesting("POST", "/", 200, ())
    assert interesting("GET", "/login", 200, ("/login",))
    assert interesting("GET", "/", 500, ())
    assert not interesting("GET", "/", 200, ())
    summary = summarize("POST", "app.lab", "/login", 200, "text/plain", "hello")
    prompt = build_prompt(summary)
    assert "exploit steps" in prompt
    assert "POST app.lab/login" in prompt
    assert "----" in prompt
