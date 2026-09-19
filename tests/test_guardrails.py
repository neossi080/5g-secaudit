"""Garde-fous : rejet des IP publiques, dry-run sans double confirmation."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.guardrails import (
    PublicTargetError,
    assert_rfc1918_target,
    extract_ipv4,
    is_rfc1918,
    resolve_active_test_gate,
)
from core.runner import CommandRunner


@pytest.mark.parametrize(
    "value",
    [
        "192.168.10.8",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "http://192.168.10.8:9999/",
        "192.168.10.8:9090",
    ],
)
def test_rfc1918_accepted(value: str) -> None:
    ip = assert_rfc1918_target(value)
    assert is_rfc1918(ip)


@pytest.mark.parametrize(
    "value",
    [
        "8.8.8.8",
        "1.1.1.1",
        "11.0.0.1",
        "172.15.0.1",
        "172.32.0.1",
        "127.0.0.1",
        "0.0.0.0",
        "https://example.com/",
        "example.com",
        "",
        "2001:db8::1",
        "[::1]",
    ],
)
def test_public_or_non_rfc1918_rejected(value: str) -> None:
    with pytest.raises(PublicTargetError):
        assert_rfc1918_target(value)


def test_extract_ipv4_from_url() -> None:
    assert str(extract_ipv4("http://192.168.70.129:80/oai")) == "192.168.70.129"


def test_active_gate_requires_both_cli_and_env() -> None:
    both = resolve_active_test_gate(
        cli_authorized=True,
        environ={"LAB_AUTHORIZATION": "confirmed"},
    )
    assert both.allowed is True
    assert both.dry_run is False

    only_cli = resolve_active_test_gate(
        cli_authorized=True,
        environ={"LAB_AUTHORIZATION": ""},
    )
    assert only_cli.allowed is False
    assert only_cli.dry_run is True

    only_env = resolve_active_test_gate(
        cli_authorized=False,
        environ={"LAB_AUTHORIZATION": "confirmed"},
    )
    assert only_env.allowed is False
    assert only_env.dry_run is True

    wrong_env = resolve_active_test_gate(
        cli_authorized=True,
        environ={"LAB_AUTHORIZATION": "yes"},
    )
    assert wrong_env.allowed is False
    assert wrong_env.dry_run is True


def _runner_log_dir() -> Path:
    path = Path(__file__).parent / "fixtures" / "runner_logs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def test_runner_refuses_public_target() -> None:
    runner = CommandRunner(log_dir=_runner_log_dir(), run_id="testpublic")
    with pytest.raises(PublicTargetError):
        runner.run(["echo", "noop"], target="8.8.8.8")


def test_runner_dry_run_when_active_without_gate() -> None:
    log_dir = _runner_log_dir()
    runner = CommandRunner(log_dir=log_dir, run_id="testdry")
    result = runner.run(
        ["python", "-c", "print('should not run')"],
        target="192.168.10.8",
        active=True,
        gate=None,
    )
    assert result.dry_run is True
    assert result.returncode is None
    log_text = (log_dir / "run_testdry.log").read_text(encoding="utf-8")
    assert "DRY-RUN" in log_text
    assert "192.168.10.8" in log_text


def test_runner_dry_run_when_gate_denies() -> None:
    log_dir = _runner_log_dir()
    runner = CommandRunner(log_dir=log_dir, run_id="testdeny")
    gate = resolve_active_test_gate(cli_authorized=False, environ={})
    result = runner.run(
        ["python", "-c", "print('nope')"],
        target="192.168.10.8",
        active=True,
        gate=gate,
    )
    assert result.skipped is True
    log_text = (log_dir / "run_testdeny.log").read_text(encoding="utf-8")
    assert "DRY-RUN" in log_text
