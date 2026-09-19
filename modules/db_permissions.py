"""Audit BDD en lecture seule : Mongo sans auth, MySQL SHOW GRANTS. Aucune écriture."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from core.guardrails import assert_rfc1918_target
from core.runner import CommandRunner

MONGO_TIMEOUT_MS = 4000
MYSQL_TIMEOUT_S = 5


@dataclass
class DbAudit:
    engine: str
    host: str
    port: int
    result: str
    severity: str
    notes: str
    evidence: str
    extra: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "host": self.host,
            "port": self.port,
            "result": self.result,
            "severity": self.severity,
            "notes": self.notes,
            "evidence": self.evidence,
            "extra": self.extra,
        }

    def result_file_text(self) -> str:
        return (
            f"RESULT: {self.result}\n"
            "CATEGORY: db_permissions\n"
            f"SEVERITY: {self.severity}\n"
            f"TOOL: {self.engine}\n"
            f"NOTES: {self.notes}\n"
            "\n---\n"
            f"{self.evidence}\n"
        )


def _classify_mysql_grants(grants: list[str]) -> tuple[str, str, str]:
    blob = "\n".join(grants).upper()
    if "ALL PRIVILEGES" in blob or "ON *.*" in blob:
        return "OUI", "CRITIQUE", "Privilèges globaux ou ALL PRIVILEGES."
    if "GRANT OPTION" in blob or "SUPER" in blob or "FILE" in blob:
        return "OUI", "CRITIQUE", "Privilèges dangereux (SUPER/FILE/GRANT OPTION)."
    if grants:
        return "NON", "FAIBLE", "SHOW GRANTS sans privilège global excessif."
    return "N.A.", "FAIBLE", "Aucun grant lu."


def audit_mongodb(
    host: str,
    port: int = 27017,
    *,
    runner: CommandRunner | None = None,
) -> DbAudit:
    """Tente une connexion sans identifiants ; list_database_names() uniquement."""
    assert_rfc1918_target(host)
    if runner:
        runner.record_event("mongo_read", target=f"{host}:{port}", detail="list_database_names")

    try:
        from pymongo import MongoClient
        from pymongo.errors import OperationFailure, PyMongoError, ServerSelectionTimeoutError
    except ImportError:
        return DbAudit(
            engine="mongodb",
            host=host,
            port=port,
            result="N.A.",
            severity="FAIBLE",
            notes="pymongo non installé.",
            evidence="ImportError: pymongo",
        )

    client = MongoClient(
        host=host,
        port=port,
        serverSelectionTimeoutMS=MONGO_TIMEOUT_MS,
        connectTimeoutMS=MONGO_TIMEOUT_MS,
    )
    try:
        names = client.list_database_names()
        evidence = f"list_database_names() sans identifiants OK: {', '.join(names[:12])}"
        if runner:
            runner.log(evidence)
        return DbAudit(
            engine="mongodb",
            host=host,
            port=port,
            result="OUI",
            severity="CRITIQUE",
            notes="MongoDB accessible sans authentification.",
            evidence=evidence,
            extra={"databases": names[:12]},
        )
    except OperationFailure as exc:
        evidence = f"OperationFailure (auth probable): {exc}"
        if runner:
            runner.log(evidence)
        return DbAudit(
            engine="mongodb",
            host=host,
            port=port,
            result="NON",
            severity="FAIBLE",
            notes="Authentification Mongo exigée.",
            evidence=evidence,
        )
    except (ServerSelectionTimeoutError, PyMongoError, OSError) as exc:
        evidence = f"Mongo injoignable: {exc}"
        if runner:
            runner.log(evidence)
        return DbAudit(
            engine="mongodb",
            host=host,
            port=port,
            result="N.A.",
            severity="FAIBLE",
            notes="Instance Mongo injoignable depuis cet hôte.",
            evidence=evidence,
        )
    finally:
        client.close()


def audit_mysql(
    host: str,
    *,
    port: int = 3306,
    user: str | None = None,
    password: str | None = None,
    database: str | None = None,
    runner: CommandRunner | None = None,
) -> DbAudit:
    """SHOW GRANTS uniquement. Aucun INSERT/UPDATE/DELETE."""
    assert_rfc1918_target(host)
    user = user if user is not None else os.environ.get("MYSQL_USER", "root")
    password = password if password is not None else os.environ.get("MYSQL_PASSWORD", "")
    if runner:
        runner.record_event("mysql_show_grants", target=f"{host}:{port}", detail="SHOW GRANTS")

    try:
        import pymysql
    except ImportError:
        return DbAudit(
            engine="mysql",
            host=host,
            port=port,
            result="N.A.",
            severity="FAIBLE",
            notes="PyMySQL non installé.",
            evidence="ImportError: pymysql",
        )

    try:
        connection = pymysql.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=database,
            connect_timeout=MYSQL_TIMEOUT_S,
            read_timeout=MYSQL_TIMEOUT_S,
            write_timeout=MYSQL_TIMEOUT_S,
        )
    except Exception as exc:  # noqa: BLE001 — on classe N.A., on n'enchaîne pas
        evidence = f"MySQL connexion impossible: {exc}"
        if runner:
            runner.log(evidence)
        return DbAudit(
            engine="mysql",
            host=host,
            port=port,
            result="N.A.",
            severity="FAIBLE",
            notes="Connexion MySQL impossible (réseau, auth, ou service down).",
            evidence=evidence,
        )

    try:
        with connection.cursor() as cursor:
            cursor.execute("SHOW GRANTS")
            rows = [str(row[0]) for row in cursor.fetchall()]
        result, severity, notes = _classify_mysql_grants(rows)
        evidence = "\n".join(rows) if rows else "(aucun grant)"
        if runner:
            runner.log(f"mysql SHOW GRANTS result={result}")
        return DbAudit(
            engine="mysql",
            host=host,
            port=port,
            result=result,
            severity=severity,
            notes=notes,
            evidence=evidence,
            extra={"grants": rows},
        )
    finally:
        connection.close()
