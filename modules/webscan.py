"""Parseurs web : nikto.txt, whatweb.txt, dirb.txt (aucune exécution d'outil)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from modules.io import optional_text

NIKTO_FILENAME = "nikto.txt"
WHATWEB_FILENAME = "whatweb.txt"
DIRB_FILENAME = "dirb.txt"

_HEADER_CANONICAL: dict[str, str] = {
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "strict-transport-security": "Strict-Transport-Security",
    "content-security-policy": "Content-Security-Policy",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

# Format Nikto actuel : "Suggested security header missing: x-frame-options"
_SUGGESTED_MISSING = re.compile(
    r"Suggested security header missing:\s*(?P<header>[\w-]+)",
    re.I,
)

# Anciennes formulations Nikto (encore présentes dans certaines versions)
_MISSING_HEADER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "X-Frame-Options",
        re.compile(r"X-Frame-Options header is not present", re.I),
    ),
    (
        "X-Content-Type-Options",
        re.compile(r"X-Content-Type-Options header is not set", re.I),
    ),
    (
        "Strict-Transport-Security",
        re.compile(r"Strict-Transport-Security.+not", re.I),
    ),
    (
        "Content-Security-Policy",
        re.compile(r"Content-Security-Policy header is not present", re.I),
    ),
)

_METHODS = re.compile(
    r"Allowed HTTP Methods?:\s*(?P<methods>.+)$",
    re.I,
)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_OSVDB = re.compile(r"\bOSVDB-\d+\b", re.I)
_TARGET_IP = re.compile(r"^\+\s+Target IP:\s+(?P<ip>\S+)", re.I | re.M)
_TARGET_PORT = re.compile(r"^\+\s+Target Port:\s+(?P<port>\d+)", re.I | re.M)
_SERVER = re.compile(r"^\+\s+Server:\s+(?P<server>.+)$", re.I | re.M)

_WHATWEB_URL = re.compile(r"^(?P<url>https?://\S+)")
_WHATWEB_STATUS = re.compile(r"\[(?P<code>\d{3})\s+(?P<reason>[^\]]+)\]")
_WHATWEB_PLUGIN = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9_+-]*)\[(?P<value>[^\]]*)\]")

_DIRB_PLUS = re.compile(
    r"^\+\s+(?P<url>\S+)\s+\(CODE:(?P<code>\d+)(?:\|SIZE:(?P<size>\d+))?\)",
    re.MULTILINE,
)
_DIRB_DIR = re.compile(r"^==>\s+DIRECTORY:\s+(?P<url>\S+)", re.MULTILINE)
_DIRB_BASE = re.compile(r"^URL_BASE:\s+(?P<url>\S+)", re.MULTILINE)
_DIRB_WORDLIST = re.compile(r"^WORDLIST_FILES:\s+(?P<path>.+)$", re.MULTILINE)
_DIRB_CODE_ALT = re.compile(
    r"^(?P<url>https?://\S+)\s+\(CODE:(?P<code>\d+)(?:\|SIZE:(?P<size>\d+))?\)",
    re.MULTILINE,
)


def _plugin_value(plugins: list[dict[str, str]], *names: str) -> str | None:
    wanted = {name.lower() for name in names}
    for plugin in plugins:
        if plugin["name"].lower() in wanted:
            return plugin["value"]
    return None


def parse_whatweb(text: str) -> dict[str, Any]:
    """Extrait URL, code HTTP, Title, X-Powered-By, HTTPServer depuis WhatWeb."""
    findings: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        url_match = _WHATWEB_URL.match(line)
        if not url_match:
            continue
        status = _WHATWEB_STATUS.search(line)
        plugins = [
            {"name": m.group("name"), "value": m.group("value")}
            for m in _WHATWEB_PLUGIN.finditer(line)
        ]
        findings.append(
            {
                "url": url_match.group("url").rstrip(","),
                "status_code": int(status.group("code")) if status else None,
                "title": _plugin_value(plugins, "title"),
                "http_server": _plugin_value(plugins, "httpserver", "http-server"),
                "x_powered_by": _plugin_value(plugins, "x-powered-by", "x_powered_by"),
                "plugins": plugins,
                "raw": line,
            }
        )
    return {"tool": "whatweb", "findings": findings}


def parse_dirb(text: str) -> dict[str, Any]:
    """Extrait URLs trouvées (CODE/SIZE) et répertoires listés par Dirb."""
    paths = [
        {
            "url": m.group("url"),
            "status_code": int(m.group("code")),
            "size": int(m.group("size")) if m.group("size") else None,
            "kind": "path",
        }
        for m in _DIRB_PLUS.finditer(text)
    ]
    if not paths:
        paths = [
            {
                "url": m.group("url"),
                "status_code": int(m.group("code")),
                "size": int(m.group("size")) if m.group("size") else None,
                "kind": "path",
            }
            for m in _DIRB_CODE_ALT.finditer(text)
        ]
    directories = [
        {"url": m.group("url"), "kind": "directory"}
        for m in _DIRB_DIR.finditer(text)
    ]
    base = _DIRB_BASE.search(text)
    wordlist = _DIRB_WORDLIST.search(text)
    return {
        "tool": "dirb",
        "url_base": base.group("url") if base else None,
        "wordlist": wordlist.group("path").strip() if wordlist else None,
        "paths": paths,
        "directories": directories,
    }


def _canonical_header(raw: str) -> str:
    key = raw.strip().lower()
    return _HEADER_CANONICAL.get(key, "-".join(part.capitalize() for part in key.split("-")))


def parse_nikto(text: str) -> dict[str, Any]:
    """Extrait en-têtes manquants, méthodes HTTP, identifiants CVE/OSVDB."""
    missing_headers: list[str] = []
    seen_headers: set[str] = set()

    for match in _SUGGESTED_MISSING.finditer(text):
        header = _canonical_header(match.group("header"))
        if header not in seen_headers:
            missing_headers.append(header)
            seen_headers.add(header)

    for header, pattern in _MISSING_HEADER_PATTERNS:
        if pattern.search(text) and header not in seen_headers:
            missing_headers.append(header)
            seen_headers.add(header)

    methods: list[str] = []
    for line in text.splitlines():
        match = _METHODS.search(line)
        if match:
            methods = [part.strip().upper() for part in match.group("methods").split(",") if part.strip()]
            break

    cves = sorted({m.group(0).upper() for m in _CVE.finditer(text)})
    osvdb = sorted({m.group(0).upper() for m in _OSVDB.finditer(text)})

    findings = [
        line.lstrip("+ ").strip()
        for line in text.splitlines()
        if line.strip().startswith("+") and "Target " not in line and "Start Time" not in line
    ]

    ip_match = _TARGET_IP.search(text)
    port_match = _TARGET_PORT.search(text)
    server_match = _SERVER.search(text)

    return {
        "tool": "nikto",
        "target_ip": ip_match.group("ip") if ip_match else None,
        "target_port": int(port_match.group("port")) if port_match else None,
        "server": server_match.group("server").strip() if server_match else None,
        "missing_headers": missing_headers,
        "allowed_methods": methods,
        "cves": cves,
        "osvdb": osvdb,
        "findings": findings,
    }


def load_webscan(core_dir: Path | str, core_name: str | None = None) -> dict[str, Any]:
    """Charge et parse nikto.txt, whatweb.txt et dirb.txt depuis raw_outputs/<cœur>/."""
    directory = Path(core_dir)
    missing: list[str] = []
    nikto_text, nikto_ok = optional_text(directory, NIKTO_FILENAME)
    whatweb_text, whatweb_ok = optional_text(directory, WHATWEB_FILENAME)
    dirb_text, dirb_ok = optional_text(directory, DIRB_FILENAME)
    if not nikto_ok:
        missing.append(NIKTO_FILENAME)
    if not whatweb_ok:
        missing.append(WHATWEB_FILENAME)
    if not dirb_ok:
        missing.append(DIRB_FILENAME)
    return {
        "core": core_name or directory.name,
        "source_dir": str(directory),
        "missing_files": missing,
        "nikto": parse_nikto(nikto_text) if nikto_text is not None else None,
        "whatweb": parse_whatweb(whatweb_text) if whatweb_text is not None else None,
        "dirb": parse_dirb(dirb_text) if dirb_text is not None else None,
    }
