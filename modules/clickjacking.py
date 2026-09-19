"""Contrôle défensif des en-têtes anti-clickjacking (GET HTTP, RFC1918 uniquement)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import requests

from core.guardrails import assert_rfc1918_target
from core.runner import CommandRunner

TIMEOUT_SECONDS = 8
USER_AGENT = "5g-secaudit-lab/0.1 (header-check)"


@dataclass
class ClickjackingCheck:
    url: str
    status_code: int | None
    x_frame_options: str | None
    content_security_policy: str | None
    frame_ancestors: str | None
    protected: bool
    result: str
    notes: str
    evidence: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status_code": self.status_code,
            "x_frame_options": self.x_frame_options,
            "content_security_policy": self.content_security_policy,
            "frame_ancestors": self.frame_ancestors,
            "protected": self.protected,
            "result": self.result,
            "notes": self.notes,
            "evidence": self.evidence,
        }

    def result_file_text(self) -> str:
        return (
            f"RESULT: {self.result}\n"
            "CATEGORY: clickjacking\n"
            "TOOL: requests\n"
            f"NOTES: {self.notes}\n"
            "\n---\n"
            f"{self.evidence}\n"
        )


def _header(headers: Any, name: str) -> str | None:
    value = headers.get(name)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _frame_ancestors(csp: str | None) -> str | None:
    if not csp:
        return None
    for directive in csp.split(";"):
        parts = directive.strip().split()
        if len(parts) >= 2 and parts[0].lower() == "frame-ancestors":
            return " ".join(parts[1:])
    return None


def _is_protected(xfo: str | None, ancestors: str | None) -> bool:
    if xfo:
        token = xfo.split(",")[0].strip().upper()
        if token in {"DENY", "SAMEORIGIN"}:
            return True
    if ancestors:
        lowered = ancestors.lower()
        if "'none'" in lowered or lowered.strip() == "none":
            return True
        if "'self'" in lowered or lowered.strip() == "self":
            return True
    return False


def check_clickjacking(
    url: str,
    *,
    runner: CommandRunner | None = None,
    session: requests.Session | None = None,
) -> ClickjackingCheck:
    """GET unique : présence de X-Frame-Options ou CSP frame-ancestors."""
    assert_rfc1918_target(url)
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("URL http(s) requise, ex. http://192.168.10.8:3000")

    client = session or requests.Session()
    if runner:
        runner.record_event("clickjacking_get", target=url, detail="GET headers only")

    try:
        response = client.get(
            url,
            timeout=TIMEOUT_SECONDS,
            allow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        )
    except requests.RequestException as exc:
        evidence = f"GET {url} échec: {exc}"
        if runner:
            runner.log(evidence)
        return ClickjackingCheck(
            url=url,
            status_code=None,
            x_frame_options=None,
            content_security_policy=None,
            frame_ancestors=None,
            protected=False,
            result="N.A.",
            notes="Cible HTTP injoignable.",
            evidence=evidence,
        )

    xfo = _header(response.headers, "X-Frame-Options")
    csp = _header(response.headers, "Content-Security-Policy")
    ancestors = _frame_ancestors(csp)
    protected = _is_protected(xfo, ancestors)
    result = "NON" if protected else "OUI"
    notes = (
        "X-Frame-Options ou CSP frame-ancestors présents."
        if protected
        else "Ni X-Frame-Options protecteur ni CSP frame-ancestors."
    )
    evidence = (
        f"GET {url} -> {response.status_code}\n"
        f"X-Frame-Options: {xfo or '(absent)'}\n"
        f"Content-Security-Policy: {csp or '(absent)'}\n"
        f"frame-ancestors: {ancestors or '(absent)'}"
    )
    if runner:
        runner.log(f"clickjacking result={result} {evidence.replace(chr(10), ' | ')}")
    return ClickjackingCheck(
        url=url,
        status_code=response.status_code,
        x_frame_options=xfo,
        content_security_policy=csp,
        frame_ancestors=ancestors,
        protected=protected,
        result=result,
        notes=notes,
        evidence=evidence,
    )
