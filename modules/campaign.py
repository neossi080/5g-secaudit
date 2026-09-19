"""Assemblage recon + webscan + findings + score pour un ou plusieurs cœurs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from modules.findings import Finding, load_findings
from modules.recon import load_recon
from modules.webscan import load_webscan
from scoring.score import CoreScore, load_weights, score_core


def assess_core(
    core_dir: Path | str,
    core_name: str,
    *,
    weights: dict[str, Any] | None = None,
) -> dict[str, Any]:
    directory = Path(core_dir)
    recon = load_recon(directory, core_name=core_name)
    webscan = load_webscan(directory, core_name=core_name)
    findings = load_findings(directory, core_name=core_name)
    scored = score_core(findings, core=core_name, weights=weights)
    return {
        "name": core_name,
        "source_dir": str(directory),
        "recon": recon,
        "webscan": webscan,
        "findings": findings,
        "score": scored,
    }


THESIS_CORE_ORDER = ("open5gs", "free5gc", "openairinterface")


def discover_cores(raw_root: Path | str) -> list[str]:
    root = Path(raw_root)
    if not root.is_dir():
        return []
    names = [
        child.name
        for child in root.iterdir()
        if child.is_dir() and not child.name.startswith(".")
    ]
    preferred = [name for name in THESIS_CORE_ORDER if name in names]
    rest = sorted(name for name in names if name not in preferred)
    return preferred + rest


def assess_campaign(
    raw_root: Path | str,
    cores: list[str] | None = None,
    *,
    weights_path: Path | str | None = None,
) -> dict[str, Any]:
    root = Path(raw_root)
    names = cores or discover_cores(root)
    weights = load_weights(weights_path)
    assessed = [assess_core(root / name, name, weights=weights) for name in names]
    ranking = sorted(assessed, key=lambda item: item["score"].score)
    return {
        "raw_root": str(root),
        "cores": assessed,
        "ranking": [item["name"] for item in ranking],
        "weights": weights,
    }


def findings_as_dict(findings: dict[str, Finding]) -> dict[str, dict[str, Any]]:
    return {
        key: {
            "category": f.category,
            "result": f.result,
            "tool": f.tool,
            "notes": f.notes,
            "evidence": f.evidence,
            "source_file": f.source_file,
            "severity": f.severity,
            "missing": f.missing,
        }
        for key, f in findings.items()
    }


def campaign_as_json(campaign: dict[str, Any]) -> dict[str, Any]:
    cores_out = []
    for core in campaign["cores"]:
        score: CoreScore = core["score"]
        cores_out.append(
            {
                "name": core["name"],
                "source_dir": core["source_dir"],
                "recon": core["recon"],
                "webscan": core["webscan"],
                "findings": findings_as_dict(core["findings"]),
                "score": score.as_dict(),
            }
        )
    return {
        "raw_root": campaign["raw_root"],
        "cores": cores_out,
        "ranking": campaign["ranking"],
        "weights": campaign["weights"],
    }
