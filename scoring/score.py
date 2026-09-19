"""Score de vulnérabilité par cœur.

score = Σ (poids_catégorie × 1 si OUI) / Σ poids des catégories applicables.

Une catégorie est applicable si le résultat est OUI ou NON.
N.A. (y compris fichier absent) est exclu : il ne pénalise pas un cœur
sur un test non réalisable (ex. WebUI injoignable).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from modules.categories import CATEGORIES
from modules.findings import Finding

DEFAULT_WEIGHTS_PATH = Path(__file__).resolve().parent / "weights.yaml"


def load_weights(path: Path | str | None = None) -> dict[str, Any]:
    target = Path(path) if path else DEFAULT_WEIGHTS_PATH
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    categories = data.get("categories") or {}
    for key in CATEGORIES:
        if key not in categories:
            raise KeyError(f"Poids manquant pour la catégorie {key!r} dans {target}")
    return categories


@dataclass
class CoreScore:
    core: str
    score: float
    percent: float
    numerator: float
    denominator: float
    applicable: int
    not_applicable: int
    oui: list[str]
    non: list[str]
    na: list[str]
    contributions: list[dict[str, Any]]

    def as_dict(self) -> dict[str, Any]:
        return {
            "core": self.core,
            "score": self.score,
            "percent": self.percent,
            "numerator": self.numerator,
            "denominator": self.denominator,
            "applicable": self.applicable,
            "not_applicable": self.not_applicable,
            "oui": self.oui,
            "non": self.non,
            "na": self.na,
            "contributions": self.contributions,
        }


def score_core(
    findings: dict[str, Finding],
    *,
    core: str,
    weights: dict[str, Any] | None = None,
) -> CoreScore:
    table = weights if weights is not None else load_weights()
    numerator = 0.0
    denominator = 0.0
    oui: list[str] = []
    non: list[str] = []
    na: list[str] = []
    contributions: list[dict[str, Any]] = []

    for category in CATEGORIES:
        finding = findings[category]
        weight = float(table[category]["weight"])
        binary = finding.binary
        if binary is None:
            na.append(category)
            contributions.append(
                {
                    "category": category,
                    "weight": weight,
                    "result": finding.result,
                    "included": False,
                    "points": 0.0,
                }
            )
            continue
        denominator += weight
        points = weight * binary
        numerator += points
        if binary == 1:
            oui.append(category)
        else:
            non.append(category)
        contributions.append(
            {
                "category": category,
                "weight": weight,
                "result": finding.result,
                "included": True,
                "points": points,
            }
        )

    score = (numerator / denominator) if denominator else 0.0
    return CoreScore(
        core=core,
        score=round(score, 4),
        percent=round(score * 100, 1),
        numerator=numerator,
        denominator=denominator,
        applicable=len(oui) + len(non),
        not_applicable=len(na),
        oui=oui,
        non=non,
        na=na,
        contributions=contributions,
    )
