"""Parseur RESULT: OUI/NON/N.A. et chargement par catégorie."""

from pathlib import Path

from modules.findings import load_findings, parse_result_text

CAMPAIGN = Path(__file__).parent / "fixtures" / "campaign"


def test_parse_result_prefixed_and_bare() -> None:
    a = parse_result_text("RESULT: OUI\nNOTES: x\n---\npreuve\n", default_category="nosqli")
    assert a.result == "OUI"
    assert a.notes == "x"
    assert "preuve" in a.evidence
    b = parse_result_text("N.A.\n\nraison", default_category="dictionary")
    assert b.result == "N.A."
    c = parse_result_text("RESULT: NON APPLICABLE\nCATEGORY: sqli\n---\n", default_category="sqli")
    assert c.result == "N.A."
    assert c.category == "sqli"


def test_load_open5gs_campaign_matrix() -> None:
    findings = load_findings(CAMPAIGN / "open5gs", core_name="open5gs")
    assert findings["nosqli"].result == "OUI"
    assert findings["db_permissions"].result == "OUI"
    assert findings["clickjacking"].result == "OUI"
    assert findings["dirtraversal"].result == "NON"
    assert findings["dictionary"].result == "N.A."
    assert findings["sqli"].result == "N.A."


def test_missing_files_are_na() -> None:
    empty = Path(__file__).parent / "fixtures" / "empty_core"
    findings = load_findings(empty, core_name="x")
    assert all(item.result == "N.A." and item.missing for item in findings.values())
