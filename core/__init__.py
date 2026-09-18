"""Fondations du cadre : cibles privées, autorisation, journalisation."""

from core.guardrails import (
    ActiveTestGate,
    PublicTargetError,
    assert_rfc1918_target,
    extract_ipv4,
    is_rfc1918,
    resolve_active_test_gate,
)
from core.runner import CommandResult, CommandRunner

__all__ = [
    "ActiveTestGate",
    "CommandResult",
    "CommandRunner",
    "PublicTargetError",
    "assert_rfc1918_target",
    "extract_ipv4",
    "is_rfc1918",
    "resolve_active_test_gate",
]
