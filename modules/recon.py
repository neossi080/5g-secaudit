"""Parseurs recon : nmap.txt, whatweb.txt, dirb.txt (aucune exécution d'outil).

Reproduit en lecture seule la section 3.1.2.A du mémoire : ports/services
(Nmap), empreinte web (WhatWeb), chemins découverts (Dirb).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from modules.io import optional_text

NMAP_FILENAME = "nmap.txt"
WHATWEB_FILENAME = "whatweb.txt"
DIRB_FILENAME = "dirb.txt"

_NMAP_HOST = re.compile(
    r"^Nmap scan report for (?:(?P<name>\S+) \((?P<ip_paren>(?:\d{1,3}\.){3}\d{1,3})\)|(?P<ip>(?:\d{1,3}\.){3}\d{1,3}))\s*$",
    re.MULTILINE,
)
_NMAP_UP = re.compile(r"^Host is up", re.MULTILINE)
_NMAP_PORT = re.compile(
    r"^(?P<port>\d+)/(?P<proto>tcp|udp)\s+(?P<state>open|closed|filtered|open\|filtered)\s+(?P<service>\S+)(?:\s+(?P<version>.*))?$",
    re.MULTILINE,
)

_WHATWEB_URL = re.compile(r"^(?P<url>https?://\S+)")
_WHATWEB_STATUS = re.compile(r"\[(?P<code>\d{3})\s+(?P<reason>[^\]]+)\]")
_WHATWEB_PLUGIN = re.compile(r"(?P<name>[A-Za-z0-9_-]+)\[(?P<value>[^\]]*)\]")

_DIRB_PLUS = re.compile(
    r"^\+\s+(?P<url>\S+)\s+\(CODE:(?P<code>\d+)\|SIZE:(?P<size>\d+)\)",
    re.MULTILINE,
)
_DIRB_DIR = re.compile(r"^==>\s+DIRECTORY:\s+(?P<url>\S+)", re.MULTILINE)
_DIRB_BASE = re.compile(r"^URL_BASE:\s+(?P<url>\S+)", re.MULTILINE)
_DIRB_WORDLIST = re.compile(r"^WORDLIST_FILES:\s+(?P<path>.+)$", re.MULTILINE)


def parse_nmap(text: str) -> dict[str, Any]:
    """Extrait hôtes, ports ouverts, services et versions depuis une sortie Nmap texte."""
    hosts: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    for line in text.splitlines():
        host_match = _NMAP_HOST.match(line.strip())
        if host_match:
            ip = host_match.group("ip_paren") or host_match.group("ip")
            current = {
                "ip": ip,
                "name": host_match.group("name"),
                "up": False,
                "ports": [],
            }
            hosts.append(current)
            continue
        if current is None:
            continue
        if _NMAP_UP.search(line):
            current["up"] = True
            continue
        port_match = _NMAP_PORT.match(line.strip())
        if port_match:
            version = (port_match.group("version") or "").strip() or None
            current["ports"].append(
                {
                    "port": int(port_match.group("port")),
                    "protocol": port_match.group("proto"),
                    "state": port_match.group("state"),
                    "service": port_match.group("service"),
                    "version": version,
                }
            )

    open_ports = [
        port
        for host in hosts
        for port in host["ports"]
        if port["state"] == "open"
    ]
    return {
        "tool": "nmap",
        "hosts": hosts,
        "open_ports": open_ports,
    }


def parse_whatweb(text: str) -> dict[str, Any]:
    """Extrait URL, code HTTP et plugins WhatWeb (Title, HTTPServer, etc.)."""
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
        title = next((p["value"] for p in plugins if p["name"].lower() == "title"), None)
        server = next(
            (p["value"] for p in plugins if p["name"].lower() in {"httpserver", "http-server"}),
            None,
        )
        findings.append(
            {
                "url": url_match.group("url").rstrip(","),
                "status_code": int(status.group("code")) if status else None,
                "title": title,
                "http_server": server,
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
            "size": int(m.group("size")),
            "kind": "path",
        }
        for m in _DIRB_PLUS.finditer(text)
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


def load_recon(core_dir: Path | str, core_name: str | None = None) -> dict[str, Any]:
    """Charge et parse nmap/whatweb/dirb depuis raw_outputs/<cœur>/."""
    directory = Path(core_dir)
    missing: list[str] = []
    nmap_text, nmap_ok = optional_text(directory, NMAP_FILENAME)
    whatweb_text, whatweb_ok = optional_text(directory, WHATWEB_FILENAME)
    dirb_text, dirb_ok = optional_text(directory, DIRB_FILENAME)
    if not nmap_ok:
        missing.append(NMAP_FILENAME)
    if not whatweb_ok:
        missing.append(WHATWEB_FILENAME)
    if not dirb_ok:
        missing.append(DIRB_FILENAME)

    return {
        "core": core_name or directory.name,
        "source_dir": str(directory),
        "missing_files": missing,
        "nmap": parse_nmap(nmap_text) if nmap_text is not None else None,
        "whatweb": parse_whatweb(whatweb_text) if whatweb_text is not None else None,
        "dirb": parse_dirb(dirb_text) if dirb_text is not None else None,
    }
