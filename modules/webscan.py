"""Parseur Nikto : nikto.txt uniquement (aucune exécution de nikto)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from modules.io import optional_text

NIKTO_FILENAME = "nikto.txt"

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


def parse_nikto(text: str) -> dict[str, Any]:
    """Extrait en-têtes manquants, méthodes HTTP, identifiants CVE/OSVDB."""
    missing_headers: list[str] = []
    seen_headers: set[str] = set()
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
    """Charge et parse nikto.txt depuis raw_outputs/<cœur>/."""
    directory = Path(core_dir)
    text, present = optional_text(directory, NIKTO_FILENAME)
    missing = [] if present else [NIKTO_FILENAME]
    return {
        "core": core_name or directory.name,
        "source_dir": str(directory),
        "missing_files": missing,
        "nikto": parse_nikto(text) if text is not None else None,
    }
