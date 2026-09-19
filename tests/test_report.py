"""Rendu Markdown du tableau 3.4."""

from pathlib import Path

from modules.campaign import assess_campaign
from reporting.generate_report import render_reports

CAMPAIGN = Path(__file__).parent / "fixtures" / "campaign"
OUT = Path(__file__).parent / "fixtures" / "campaign_out"


def test_report_contains_table_and_scores() -> None:
    campaign = assess_campaign(CAMPAIGN)
    paths = render_reports(campaign, OUT)
    md = paths["markdown"].read_text(encoding="utf-8")
    assert "| Attaque | open5gs | free5gc | openairinterface |" in md
    assert md.count("\n| Attaque par dictionnaire |") == 1
    assert "Injection NoSQL" in md
    assert "OUI" in md
    assert "N.A." in md
    html = paths["html"].read_text(encoding="utf-8")
    assert "report.html" == paths["html"].name
    assert "open5gs" in html
