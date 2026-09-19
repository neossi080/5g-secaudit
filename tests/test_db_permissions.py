"""Audit BDD lecture seule : RFC1918, pas d'écriture."""

from unittest.mock import MagicMock, patch

import pytest

pymongo = pytest.importorskip("pymongo")

from core.guardrails import PublicTargetError
from modules.db_permissions import _classify_mysql_grants, audit_mongodb, audit_mysql


def test_mongo_rejects_public_host() -> None:
    with pytest.raises(PublicTargetError):
        audit_mongodb("8.8.8.8")


def test_mysql_rejects_public_host() -> None:
    with pytest.raises(PublicTargetError):
        audit_mysql("1.1.1.1")


def test_mongo_oui_when_unauthenticated_list_works() -> None:
    client = MagicMock()
    client.list_database_names.return_value = ["admin", "open5gs"]
    with patch("pymongo.MongoClient", return_value=client):
        audit = audit_mongodb("192.168.10.8", port=27017)
    assert audit.result == "OUI"
    assert audit.severity == "CRITIQUE"
    client.list_database_names.assert_called_once()
    client.close.assert_called_once()


def test_mongo_non_when_auth_required() -> None:
    from pymongo.errors import OperationFailure

    client = MagicMock()
    client.list_database_names.side_effect = OperationFailure("auth failed", 13)
    with patch("pymongo.MongoClient", return_value=client):
        audit = audit_mongodb("192.168.10.8")
    assert audit.result == "NON"


def test_classify_mysql_all_privileges() -> None:
    result, severity, _notes = _classify_mysql_grants(
        ["GRANT ALL PRIVILEGES ON *.* TO 'root'@'%'"]
    )
    assert result == "OUI"
    assert severity == "CRITIQUE"
