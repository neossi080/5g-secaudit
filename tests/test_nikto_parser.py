"""Parseur Nikto : en-têtes manquants, méthodes HTTP, CVE."""

from __future__ import annotations

from pathlib import Path

from modules.webscan import load_webscan, parse_dirb, parse_nikto, parse_whatweb

FIXTURES = Path(__file__).parent / "fixtures" / "open5gs"


def test_parse_nikto_missing_headers_methods_cve() -> None:
    text = (FIXTURES / "nikto.txt").read_text(encoding="utf-8")
    parsed = parse_nikto(text)
    assert parsed["target_ip"] == "192.168.10.8"
    assert parsed["target_port"] == 9999
    assert parsed["server"] is not None
    assert "nginx" in parsed["server"]
    assert "X-Frame-Options" in parsed["missing_headers"]
    assert "X-Content-Type-Options" in parsed["missing_headers"]
    assert parsed["allowed_methods"] == ["GET", "HEAD", "POST", "OPTIONS"]
    assert "CVE-2021-23017" in parsed["cves"]
    assert "OSVDB-3092" in parsed["osvdb"]


def test_parse_nikto_suggested_security_header_missing() -> None:
    text = (FIXTURES / "nikto_suggested.txt").read_text(encoding="utf-8")
    parsed = parse_nikto(text)
    assert parsed["target_port"] == 3000
    assert "X-Frame-Options" in parsed["missing_headers"]
    assert "Content-Security-Policy" in parsed["missing_headers"]
    assert "X-Content-Type-Options" in parsed["missing_headers"]
    assert "Strict-Transport-Security" in parsed["missing_headers"]
    assert "Referrer-Policy" in parsed["missing_headers"]
    assert "Permissions-Policy" in parsed["missing_headers"]


def test_parse_nikto_empty() -> None:
    parsed = parse_nikto("")
    assert parsed["missing_headers"] == []
    assert parsed["allowed_methods"] == []
    assert parsed["cves"] == []
    assert parsed["target_ip"] is None


def test_load_webscan_missing() -> None:
    empty = Path(__file__).parent / "fixtures" / "empty_core"
    loaded = load_webscan(empty, core_name="openairinterface")
    assert loaded["nikto"] is None
    assert loaded["whatweb"] is None
    assert loaded["dirb"] is None
    assert "nikto.txt" in loaded["missing_files"]
    assert "whatweb.txt" in loaded["missing_files"]
    assert "dirb.txt" in loaded["missing_files"]


def test_load_webscan_from_fixtures() -> None:
    loaded = load_webscan(FIXTURES, core_name="open5gs")
    assert loaded["missing_files"] == []
    assert loaded["nikto"]["target_port"] == 9999
    assert loaded["whatweb"]["findings"]
    assert loaded["dirb"]["paths"]


def test_webscan_parse_whatweb_x_powered_by() -> None:
    text = (FIXTURES / "whatweb.txt").read_text(encoding="utf-8")
    parsed = parse_whatweb(text)
    express = next(item for item in parsed["findings"] if ":3000" in item["url"])
    assert express["x_powered_by"] == "Express"
    assert express["title"] == "Open5GS"


def test_webscan_parse_dirb_paths() -> None:
    text = (FIXTURES / "dirb.txt").read_text(encoding="utf-8")
    parsed = parse_dirb(text)
    urls = {item["url"] for item in parsed["paths"]}
    assert "http://192.168.10.8:9999/login" in urls
