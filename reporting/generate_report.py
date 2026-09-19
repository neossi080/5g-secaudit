"""Génère JSON + Markdown + HTML au format tableau 3.4."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from modules.campaign import assess_campaign, campaign_as_json
from modules.categories import CATEGORIES, LABELS_FR
from reporting.countermeasures import COUNTERMEASURES

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def _md_table(headers: list[str], rows: list[list[str]]) -> str:
    head = "| " + " | ".join(headers) + " |"
    sep = "| " + " | ".join("---" for _ in headers) + " |"
    body = ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join([head, sep, *body])


def _open_ports_summary(core: dict[str, Any]) -> str:
    nmap = (core.get("recon") or {}).get("nmap") or {}
    ports = nmap.get("open_ports") or []
    if not ports:
        missing = (core.get("recon") or {}).get("missing_files") or []
        return "n/a (nmap.txt absent)" if "nmap.txt" in missing else "aucun port open parsé"
    return ", ".join(
        f"{p['port']}/{p['protocol']} {p['service']}" + (f" ({p['version']})" if p.get("version") else "")
        for p in ports
    )


def _whatweb_summary(core: dict[str, Any]) -> str:
    whatweb = (core.get("webscan") or {}).get("whatweb") or (core.get("recon") or {}).get("whatweb") or {}
    findings = whatweb.get("findings") or []
    if not findings:
        return "n/a"
    parts = []
    for item in findings:
        bit = item.get("url") or "?"
        if item.get("title"):
            bit += f" title={item['title']}"
        if item.get("x_powered_by"):
            bit += f" x_powered_by={item['x_powered_by']}"
        parts.append(bit)
    return " ; ".join(parts)


def _dirb_count(core: dict[str, Any]) -> str:
    dirb = (core.get("webscan") or {}).get("dirb") or (core.get("recon") or {}).get("dirb") or {}
    paths = dirb.get("paths") or []
    dirs = dirb.get("directories") or []
    return f"{len(paths)} chemins, {len(dirs)} répertoires"


def _nikto_headers(core: dict[str, Any]) -> str:
    nikto = (core.get("webscan") or {}).get("nikto") or {}
    headers = nikto.get("missing_headers") or []
    return ", ".join(headers) if headers else "aucun (ou nikto.txt absent)"


def build_view(campaign: dict[str, Any]) -> dict[str, Any]:
    cores_view = []
    for core in campaign["cores"]:
        cores_view.append(
            {
                "name": core["name"],
                "score": core["score"],
                "findings": core["findings"],
                "open_ports_summary": _open_ports_summary(core),
                "whatweb_summary": _whatweb_summary(core),
                "dirb_count": _dirb_count(core),
                "nikto_headers": _nikto_headers(core),
            }
        )

    table_rows = []
    for category in CATEGORIES:
        cells = []
        classes = []
        for core in campaign["cores"]:
            result = core["findings"][category].result
            cells.append(result)
            if result == "OUI":
                classes.append("oui")
            elif result == "NON":
                classes.append("non")
            else:
                classes.append("na")
        table_rows.append(
            {
                "category": category,
                "label": LABELS_FR[category],
                "cells": cells,
                "classes": classes,
            }
        )

    weaknesses = []
    for core in campaign["cores"]:
        for category in CATEGORIES:
            finding = core["findings"][category]
            if finding.result != "OUI":
                continue
            weaknesses.append(
                {
                    "core": core["name"],
                    "category": category,
                    "label": LABELS_FR[category],
                    "source_file": finding.source_file,
                    "tool": finding.tool,
                    "notes": finding.notes,
                    "evidence": finding.evidence,
                }
            )

    countermeasure_blocks = []
    for category in CATEGORIES:
        affected = [
            core["name"]
            for core in campaign["cores"]
            if core["findings"][category].result == "OUI"
        ]
        countermeasure_blocks.append(
            {
                "category": category,
                "label": LABELS_FR[category],
                "affected": affected,
                "tips": COUNTERMEASURES.get(category, []),
            }
        )

    matrix_md = _md_table(
        ["Attaque", *[core["name"] for core in cores_view]],
        [[row["label"], *row["cells"]] for row in table_rows],
    )
    scores_md = _md_table(
        ["Cœur", "Score (0–1)", "Score (%)", "Tests applicables", "N.A.", "Catégories OUI"],
        [
            [
                core["name"],
                f"{core['score'].score:.4f}",
                str(core["score"].percent),
                str(core["score"].applicable),
                str(core["score"].not_applicable),
                ", ".join(core["score"].oui) or "—",
            ]
            for core in cores_view
        ],
    )

    return {
        "cores": cores_view,
        "table_rows": table_rows,
        "matrix_md": matrix_md,
        "scores_md": scores_md,
        "weaknesses": weaknesses,
        "countermeasure_blocks": countermeasure_blocks,
        "ranking": campaign["ranking"],
    }


def render_reports(campaign: dict[str, Any], output_dir: Path | str) -> dict[str, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    view = build_view(campaign)
    loader = FileSystemLoader(str(TEMPLATES_DIR))
    env_md = Environment(loader=loader, autoescape=False, trim_blocks=True, lstrip_blocks=True)
    env_html = Environment(loader=loader, autoescape=True, trim_blocks=True, lstrip_blocks=True)
    md = env_md.get_template("report.md.j2").render(**view)
    html = env_html.get_template("report.html.j2").render(**view)
    json_path = out / "campaign.json"
    md_path = out / "report.md"
    html_path = out / "report.html"
    json_path.write_text(
        json.dumps(campaign_as_json(campaign), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    md_path.write_text(md, encoding="utf-8")
    html_path.write_text(html, encoding="utf-8")
    return {"json": json_path, "markdown": md_path, "html": html_path}


def generate(
    raw_root: Path | str,
    output_dir: Path | str,
    cores: list[str] | None = None,
    weights_path: Path | str | None = None,
) -> dict[str, Path]:
    campaign = assess_campaign(raw_root, cores=cores, weights_path=weights_path)
    return render_reports(campaign, output_dir)
