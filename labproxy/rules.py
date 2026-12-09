"""Match intercept paths, dropped hosts, and header replacements.

Paths are URL paths without the query string.
`/login` matches `/login` and `/login/next`, and does not match `/login2`.
A rule that ends in `/` also matches that directory. `/api/` matches `/api` and `/api/v1`.

Hosts are compared case-insensitively. `blocked.lab` is an exact host.
`.blocked.lab` also matches subdomains such as `a.blocked.lab`.
"""

from __future__ import annotations

from labproxy.config import HeaderRule


def normalize_host(host: str) -> str:
    return host.strip().rstrip(".").lower()


def normalize_path(path: str) -> str:
    path = path.split("?", 1)[0].split("#", 1)[0].strip()
    if not path:
        return "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def host_matches(host: str, rule: str) -> bool:
    host = normalize_host(host)
    rule = normalize_host(rule)
    if not host or not rule:
        return False
    if rule.startswith("."):
        base = rule[1:]
        return host == base or host.endswith(rule)
    return host == rule


def host_dropped(host: str, drop_hosts: tuple[str, ...]) -> bool:
    return any(host_matches(host, rule) for rule in drop_hosts)


def path_intercepted(path: str, intercept_paths: tuple[str, ...]) -> bool:
    path = normalize_path(path)
    for raw in intercept_paths:
        rule = normalize_path(raw)
        if rule.endswith("/"):
            if path == rule[:-1] or path.startswith(rule):
                return True
        elif path == rule or path.startswith(rule + "/"):
            return True
    return False


def headers_for(host: str, rules: tuple[HeaderRule, ...]) -> list[tuple[str, str]]:
    matched: list[tuple[str, str]] = []
    for rule in rules:
        if rule.host and not host_matches(host, rule.host):
            continue
        matched.append((rule.name, rule.value))
    return matched
