"""Parseur des fichiers *_result.txt (RESULT: OUI|NON|N.A.)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from modules.categories import (
    CATEGORIES,
    CATEGORY_FILES,
    EVIDENCE_MAX_CHARS,
)
from modules.io import optional_text

_RESULT_ALIASES = {
    "OUI": "OUI",
    "YES": "OUI",
    "TRUE": "OUI",
    "VULN": "OUI",
    "VULNERABLE": "OUI",
    "NON": "NON",
    "NO": "NON",
    "FALSE": "NON",
    "NA": "N.A.",
    "N.A.": "N.A.",
    "N.A": "N.A.",
    "NON APPLICABLE": "N.A.",
    "NON APPLICABLE.": "N.A.",
    "NOT APPLICABLE": "N.A.",
}

_META = re.compile(r"^(?P<key>[A-Za-z_]+)\s*:\s*(?P<value>.*)$")


@dataclass
class Finding:
    category: str
    result: str
    tool: str | None = None
    notes: str = ""
    evidence: str = ""
    source_file: str | None = None
    severity: str | None = None
    tested_at: str | None = None
    missing: bool = False
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def binary(self) -> int | None:
        """1 si OUI (vulnérable), 0 si NON, None si N.A. / absent."""
        if self.result == "OUI":
            return 1
        if self.result == "NON":
            return 0
        return None


def normalize_result(raw: str) -> str | None:
    token = re.sub(r"\s+", " ", (raw or "").strip().upper())
    token = token.replace("RESULT:", "").strip()
    return _RESULT_ALIASES.get(token)


def parse_result_text(text: str, *, default_category: str | None = None) -> Finding:
    """Interprète un *_result.txt : métadonnées puis preuve après ---."""
    if "---" in text:
        header, evidence = text.split("---", 1)
    else:
        lines = text.splitlines()
        header = lines[0] if lines else ""
        evidence = "\n".join(lines[1:]) if len(lines) > 1 else ""

    meta: dict[str, str] = {}
    first_result: str | None = None
    for line in header.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        direct = normalize_result(stripped)
        if direct and first_result is None and ":" not in stripped.split()[0]:
            first_result = direct
            continue
        match = _META.match(stripped)
        if not match:
            if first_result is None:
                first_result = normalize_result(stripped)
            continue
        key = match.group("key").strip().upper()
        value = match.group("value").strip()
        meta[key] = value
        if key == "RESULT" and first_result is None:
            first_result = normalize_result(value)

    category = (meta.get("CATEGORY") or default_category or "").strip().lower()
    result = first_result or normalize_result(meta.get("RESULT", "")) or "N.A."
    evidence_trim = evidence.strip()[:EVIDENCE_MAX_CHARS]
    return Finding(
        category=category,
        result=result,
        tool=meta.get("TOOL"),
        notes=meta.get("NOTES", ""),
        evidence=evidence_trim,
        severity=meta.get("SEVERITY"),
        tested_at=meta.get("TESTED_AT"),
        extra={k.lower(): v for k, v in meta.items()},
    )


def load_findings(core_dir: Path | str, core_name: str | None = None) -> dict[str, Finding]:
    """Une Finding par catégorie du tableau 3.4 ; fichier absent → N.A."""
    directory = Path(core_dir)
    found: dict[str, Finding] = {}
    used_files: set[str] = set()

    for category in CATEGORIES:
        for filename in CATEGORY_FILES[category]:
            text, present = optional_text(directory, filename)
            if not present or text is None:
                continue
            parsed = parse_result_text(text, default_category=category)
            if parsed.category in CATEGORIES:
                category_key = parsed.category
            else:
                category_key = category
            if category_key in found:
                continue
            parsed.category = category_key
            parsed.source_file = filename
            found[category_key] = parsed
            used_files.add(filename)
            break

    out: dict[str, Finding] = {}
    for category in CATEGORIES:
        if category in found:
            out[category] = found[category]
        else:
            out[category] = Finding(
                category=category,
                result="N.A.",
                notes="Fichier de résultat absent.",
                missing=True,
            )
    _ = core_name
    return out
