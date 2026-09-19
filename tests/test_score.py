"""Score : N.A. exclus, OUI pondéré."""

from pathlib import Path

from modules.campaign import assess_campaign
from modules.findings import Finding, load_findings
from scoring.score import load_weights, score_core

CAMPAIGN = Path(__file__).parent / "fixtures" / "campaign"


def test_na_excluded_from_denominator() -> None:
    findings = {
        "dictionary": Finding("dictionary", "N.A."),
        "bruteforce": Finding("bruteforce", "N.A."),
        "sqli": Finding("sqli", "N.A."),
        "nosqli": Finding("nosqli", "OUI"),
        "jwt": Finding("jwt", "N.A."),
        "dirtraversal": Finding("dirtraversal", "NON"),
        "clickjacking": Finding("clickjacking", "OUI"),
        "dos": Finding("dos", "NON"),
        "db_permissions": Finding("db_permissions", "OUI"),
    }
    scored = score_core(findings, core="demo", weights=load_weights())
    # applicable: nosqli 3, dirtraversal 2, clickjacking 1, dos 2, db 3 → den 11 ; num 3+1+3=7
    assert scored.denominator == 11
    assert scored.numerator == 7
    assert scored.score == round(7 / 11, 4)
    assert "dictionary" in scored.na
    assert "nosqli" in scored.oui
    assert "dirtraversal" in scored.non


def test_all_na_score_zero() -> None:
    findings = {key: Finding(key, "N.A.") for key in (
        "dictionary", "bruteforce", "sqli", "nosqli", "jwt",
        "dirtraversal", "clickjacking", "dos", "db_permissions",
    )}
    scored = score_core(findings, core="empty")
    assert scored.score == 0
    assert scored.denominator == 0


def test_campaign_ranking_free5gc_least_vulnerable() -> None:
    campaign = assess_campaign(CAMPAIGN)
    assert campaign["ranking"][0] == "free5gc"
    by_name = {item["name"]: item["score"] for item in campaign["cores"]}
    assert by_name["free5gc"].score < by_name["openairinterface"].score
    assert by_name["openairinterface"].score < by_name["open5gs"].score


def test_load_findings_used_in_score() -> None:
    findings = load_findings(CAMPAIGN / "open5gs")
    scored = score_core(findings, core="open5gs")
    assert scored.percent == round(scored.score * 100, 1)
