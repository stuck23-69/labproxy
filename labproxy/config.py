"""Load and check config.json. The proxy refuses a non-loopback listen address."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

DEFAULTS: dict[str, object] = {
    "listen_host": "127.0.0.1",
    "listen_port": 8080,
    "intercept_paths": ["/login", "/api/"],
    "drop_hosts": [],
    "replace_headers": [],
    "ai_note": False,
    "ollama_url": "http://127.0.0.1:11434/api/generate",
    "ollama_model": "llama3.2",
    "history_file": "labproxy_history.jsonl",
    "max_body_chars": 4000,
}


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class HeaderRule:
    name: str
    value: str
    host: str | None = None


@dataclass(frozen=True)
class Config:
    listen_host: str
    listen_port: int
    intercept_paths: tuple[str, ...]
    drop_hosts: tuple[str, ...]
    replace_headers: tuple[HeaderRule, ...]
    ai_note: bool
    ollama_url: str
    ollama_model: str
    history_file: Path
    max_body_chars: int
    source: Path


def default_config_path() -> Path:
    cwd_file = Path.cwd() / "config.json"
    if cwd_file.is_file():
        return cwd_file
    return Path(__file__).resolve().parent.parent / "config.json"


def load_config(path: Path | None = None) -> Config:
    source = (path or default_config_path()).expanduser().resolve()
    if not source.is_file():
        raise ConfigError(f"config file not found: {source}")
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{source}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{source}: config must be a JSON object")

    unknown = sorted(set(raw) - set(DEFAULTS))
    if unknown:
        raise ConfigError(f"{source}: unknown setting {unknown[0]}")

    data = dict(DEFAULTS)
    data.update(raw)
    listen_host = _loopback_host(data["listen_host"], source)
    listen_port = _port(data["listen_port"], source)
    ai_note = _bool(data["ai_note"], "ai_note", source)
    ollama_url = _ollama_url(data["ollama_url"], source)
    ollama_model = _text(data["ollama_model"], "ollama_model", source)
    max_body = _body_limit(data["max_body_chars"], source)
    history = _history_path(data["history_file"], source)

    return Config(
        listen_host=listen_host,
        listen_port=listen_port,
        intercept_paths=_str_tuple(data["intercept_paths"], "intercept_paths", source),
        drop_hosts=_str_tuple(data["drop_hosts"], "drop_hosts", source),
        replace_headers=_header_rules(data["replace_headers"], source),
        ai_note=ai_note,
        ollama_url=ollama_url,
        ollama_model=ollama_model,
        history_file=history,
        max_body_chars=max_body,
        source=source,
    )


def _loopback_host(value: object, source: Path) -> str:
    if not isinstance(value, str) or value.strip().lower() not in LOOPBACK_HOSTS:
        raise ConfigError(
            f"{source}: listen_host must be 127.0.0.1, localhost, or ::1"
        )
    host = value.strip().lower()
    if host == "localhost":
        return "127.0.0.1"
    return host


def _port(value: object, source: Path) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ConfigError(f"{source}: listen_port must be an integer from 1 to 65535")
    return value


def _bool(value: object, name: str, source: Path) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{source}: {name} must be true or false")
    return value


def _text(value: object, name: str, source: Path) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{source}: {name} must be a non-empty string")
    return value.strip()


def _ollama_url(value: object, source: Path) -> str:
    url = _text(value, "ollama_url", source)
    host = (urlparse(url).hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise ConfigError(f"{source}: ollama_url must point at a loopback address")
    return url


def _body_limit(value: object, source: Path) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100_000:
        raise ConfigError(f"{source}: max_body_chars must be an integer from 0 to 100000")
    return value


def _history_path(value: object, source: Path) -> Path:
    text = _text(value, "history_file", source)
    path = Path(text).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    return path.resolve()


def _str_tuple(value: object, name: str, source: Path) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ConfigError(f"{source}: {name} must be a list of non-empty strings")
    return tuple(item.strip() for item in value)


def _header_rules(value: object, source: Path) -> tuple[HeaderRule, ...]:
    if not isinstance(value, list):
        raise ConfigError(f"{source}: replace_headers must be a list")
    rules: list[HeaderRule] = []
    for item in value:
        if not isinstance(item, dict):
            raise ConfigError(f"{source}: each replace_headers item must be an object")
        extra = set(item) - {"name", "value", "host"}
        if extra or "name" not in item or "value" not in item:
            raise ConfigError(
                f"{source}: replace_headers items need name and value, and may set host"
            )
        name = item["name"]
        header_value = item["value"]
        host = item.get("host")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"{source}: header name must be a non-empty string")
        if not isinstance(header_value, str):
            raise ConfigError(f"{source}: header value must be a string")
        if host is not None and (not isinstance(host, str) or not host.strip()):
            raise ConfigError(f"{source}: header host must be a non-empty string")
        rules.append(
            HeaderRule(
                name=name.strip(),
                value=header_value,
                host=host.strip() if isinstance(host, str) else None,
            )
        )
    return tuple(rules)
