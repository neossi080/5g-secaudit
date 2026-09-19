"""Parseurs recon : nmap, whatweb, dirb depuis des fichiers texte."""

from __future__ import annotations

from pathlib import Path

from modules.recon import load_recon, parse_dirb, parse_nmap, parse_whatweb

FIXTURES = Path(__file__).parent / "fixtures" / "open5gs"


def test_parse_nmap_open_ports_and_versions() -> None:
    text = (FIXTURES / "nmap.txt").read_text(encoding="utf-8")
    parsed = parse_nmap(text)
    assert parsed["hosts"][0]["ip"] == "192.168.10.8"
    assert parsed["hosts"][0]["up"] is True
    ports = {item["port"]: item for item in parsed["open_ports"]}
    assert 22 in ports
    assert 9999 in ports
    assert ports[22]["service"] == "ssh"
    assert ports[22]["version"] is not None
    assert "OpenSSH" in ports[22]["version"]
    assert ports[9999]["service"] == "abyss"


def test_parse_nmap_named_host() -> None:
    text = "Nmap scan report for open5gs.lab (192.168.10.8)\nHost is up.\n80/tcp open  http    nginx\n"
    parsed = parse_nmap(text)
    assert parsed["hosts"][0]["name"] == "open5gs.lab"
    assert parsed["hosts"][0]["ip"] == "192.168.10.8"
    assert parsed["open_ports"][0]["port"] == 80


def test_parse_whatweb_title_and_server() -> None:
    text = (FIXTURES / "whatweb.txt").read_text(encoding="utf-8")
    parsed = parse_whatweb(text)
    assert len(parsed["findings"]) == 3
    first = parsed["findings"][0]
    assert first["url"].startswith("http://192.168.10.8:9999")
    assert first["status_code"] == 200
    assert first["title"] == "Open5GS"
    assert "nginx" in (first["http_server"] or "")
    express = parsed["findings"][2]
    assert express["x_powered_by"] == "Express"
    assert express["url"].endswith(":3000")


def test_parse_dirb_paths_and_directories() -> None:
    text = (FIXTURES / "dirb.txt").read_text(encoding="utf-8")
    parsed = parse_dirb(text)
    assert parsed["url_base"] == "http://192.168.10.8:9999/"
    urls = {item["url"] for item in parsed["paths"]}
    assert "http://192.168.10.8:9999/login" in urls
    assert parsed["directories"][0]["url"].endswith("/css/")


def test_load_recon_missing_files() -> None:
    empty = Path(__file__).parent / "fixtures" / "empty_core"
    loaded = load_recon(empty, core_name="free5gc")
    assert loaded["core"] == "free5gc"
    assert loaded["nmap"] is None
    assert "nmap.txt" in loaded["missing_files"]
    assert "whatweb.txt" in loaded["missing_files"]
    assert "dirb.txt" in loaded["missing_files"]


def test_load_recon_from_fixtures() -> None:
    loaded = load_recon(FIXTURES, core_name="open5gs")
    assert loaded["missing_files"] == []
    assert loaded["nmap"]["open_ports"]
    assert loaded["whatweb"]["findings"]
    assert loaded["dirb"]["paths"]
