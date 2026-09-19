"""Parseur recon : nmap.txt (WhatWeb/Dirb restent disponibles via load_recon).

WhatWeb et Dirb sont implémentés dans modules.webscan (parse_whatweb, parse_dirb)
et réexportés ici pour load_recon et les imports existants.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from modules.io import optional_text
from modules.webscan import (
    DIRB_FILENAME,
    WHATWEB_FILENAME,
    parse_dirb,
    parse_whatweb,
)

NMAP_FILENAME = "nmap.txt"

_NMAP_HOST = re.compile(
    r"^Nmap scan report for (?:(?P<name>\S+) \((?P<ip_paren>(?:\d{1,3}\.){3}\d{1,3})\)|(?P<ip>(?:\d{1,3}\.){3}\d{1,3}))\s*$",
    re.MULTILINE,
)
_NMAP_UP = re.compile(r"^Host is up", re.MULTILINE)
_NMAP_PORT = re.compile(
    r"^(?P<port>\d+)/(?P<proto>tcp|udp)\s+(?P<state>open|closed|filtered|open\|filtered)\s+(?P<service>\S+)(?:\s+(?P<version>.*))?$",
    re.MULTILINE,
)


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


def load_recon(core_dir: Path | str, core_name: str | None = None) -> dict[str, Any]:
    """Charge nmap, et aussi whatweb/dirb s'ils sont présents (même dossier)."""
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


__all__ = [
    "NMAP_FILENAME",
    "load_recon",
    "parse_dirb",
    "parse_nmap",
    "parse_whatweb",
]
