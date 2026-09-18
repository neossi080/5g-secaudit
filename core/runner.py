"""Wrapper d'exécution journalisé : horodatage, commande, code de sortie, cible.

Dans cette V1 le runner sert surtout à tracer les lectures autorisées
(requêtes d'en-têtes, audits BDD en lecture seule) et à enregistrer
les campagnes de parsing. Il n'est pas un lanceur d'outils offensifs.
"""

from __future__ import annotations

import logging
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence

from core.guardrails import ActiveTestGate, PublicTargetError, assert_rfc1918_target


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def default_run_id(now: datetime | None = None) -> str:
    stamp = (now or _utc_now()).strftime("%Y%m%dT%H%M%SZ")
    return stamp


@dataclass
class CommandResult:
    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    dry_run: bool
    target: str | None = None
    duration_seconds: float = 0.0
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def skipped(self) -> bool:
        return self.dry_run


class CommandRunner:
    """Journalise chaque action dans logs/run_<timestamp>.log."""

    def __init__(
        self,
        log_dir: Path | str = "logs",
        run_id: str | None = None,
        require_rfc1918: bool = True,
    ) -> None:
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or default_run_id()
        self.require_rfc1918 = require_rfc1918
        self.log_path = self.log_dir / f"run_{self.run_id}.log"
        self._logger = self._build_logger()

    def _build_logger(self) -> logging.Logger:
        logger = logging.getLogger(f"secaudit.runner.{self.run_id}")
        logger.setLevel(logging.INFO)
        logger.handlers.clear()
        logger.propagate = False
        handler = logging.FileHandler(self.log_path, encoding="utf-8")
        handler.setFormatter(
            logging.Formatter("%(asctime)sZ %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S")
        )
        logger.addHandler(handler)
        return logger

    def log(self, message: str, *, level: int = logging.INFO) -> None:
        self._logger.log(level, message)

    def _check_target(self, target: str | None) -> None:
        if target is None:
            return
        if self.require_rfc1918:
            assert_rfc1918_target(target)

    def record_event(
        self,
        action: str,
        *,
        target: str | None = None,
        detail: str = "",
        returncode: int | None = None,
    ) -> None:
        """Trace une action non-subprocess (ex. GET d'en-têtes, parsing de fichier)."""
        if target is not None:
            try:
                self._check_target(target)
            except PublicTargetError:
                self.log(f"REFUS cible={target!r} action={action} {detail}".strip())
                raise
        parts = [f"EVENT action={action}"]
        if target is not None:
            parts.append(f"target={target}")
        if returncode is not None:
            parts.append(f"exit={returncode}")
        if detail:
            parts.append(detail)
        self.log(" ".join(parts))

    def run(
        self,
        argv: Sequence[str],
        *,
        target: str | None = None,
        timeout: float = 60.0,
        cwd: Path | str | None = None,
        env: Mapping[str, str] | None = None,
        dry_run: bool = False,
        gate: ActiveTestGate | None = None,
        active: bool = False,
    ) -> CommandResult:
        """Exécute argv si autorisé ; sinon journalise sans lancer le processus.

        Si active=True, le portail d'autorisation (gate) impose le dry-run
        dès qu'il n'est pas allowed. Les lectures passives ne passent pas active=True.
        """
        argv_tuple = tuple(str(part) for part in argv)
        if not argv_tuple:
            raise ValueError("argv ne peut pas être vide.")

        if target is not None:
            self._check_target(target)

        if active:
            if gate is None:
                dry_run = True
                reason = "Test actif sans portail d'autorisation : dry-run forcé."
            elif not gate.allowed:
                dry_run = True
                reason = gate.reason
            else:
                reason = gate.reason
        else:
            reason = ""

        rendered = " ".join(argv_tuple)
        if dry_run:
            self.log(
                f"DRY-RUN target={target or '-'} cmd={rendered!r} "
                f"{reason}".strip()
            )
            return CommandResult(
                argv=argv_tuple,
                returncode=None,
                stdout="",
                stderr="",
                timed_out=False,
                dry_run=True,
                target=target,
            )

        self.log(f"EXEC start target={target or '-'} cmd={rendered!r} timeout={timeout}s")
        started = _utc_now()
        try:
            completed = subprocess.run(
                argv_tuple,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=cwd,
                env=dict(env) if env is not None else None,
            )
        except FileNotFoundError as exc:
            duration = (_utc_now() - started).total_seconds()
            self.log(
                f"EXEC missing target={target or '-'} cmd={rendered!r} "
                f"exit=127 duration={duration:.3f}s err={exc}"
            )
            return CommandResult(
                argv=argv_tuple,
                returncode=127,
                stdout="",
                stderr=str(exc),
                timed_out=False,
                dry_run=False,
                target=target,
                duration_seconds=duration,
            )
        except subprocess.TimeoutExpired as exc:
            duration = (_utc_now() - started).total_seconds()
            stdout = exc.stdout if isinstance(exc.stdout, str) else ""
            stderr = exc.stderr if isinstance(exc.stderr, str) else ""
            self.log(
                f"EXEC timeout target={target or '-'} cmd={rendered!r} "
                f"exit=None duration={duration:.3f}s"
            )
            return CommandResult(
                argv=argv_tuple,
                returncode=None,
                stdout=stdout or "",
                stderr=stderr or "timeout",
                timed_out=True,
                dry_run=False,
                target=target,
                duration_seconds=duration,
            )

        duration = (_utc_now() - started).total_seconds()
        self.log(
            f"EXEC done target={target or '-'} cmd={rendered!r} "
            f"exit={completed.returncode} duration={duration:.3f}s"
        )
        return CommandResult(
            argv=argv_tuple,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
            timed_out=False,
            dry_run=False,
            target=target,
            duration_seconds=duration,
        )


def configure_stdio_logging() -> None:
    """Optionnel : echo des logs runner aussi sur stderr (CLI)."""
    logging.basicConfig(stream=sys.stderr, level=logging.INFO)
