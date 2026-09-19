"""GET d'en-têtes : RFC1918 obligatoire, pas de requête vers IP publique."""

from unittest.mock import MagicMock

import pytest
import requests

from core.guardrails import PublicTargetError
from modules.clickjacking import check_clickjacking


def test_clickjacking_rejects_public_ip() -> None:
    with pytest.raises(PublicTargetError):
        check_clickjacking("http://8.8.8.8/")


def test_clickjacking_oui_when_headers_absent() -> None:
    session = MagicMock()
    response = MagicMock()
    response.status_code = 200
    response.headers = {}
    session.get.return_value = response
    check = check_clickjacking("http://192.168.10.8:3000/", session=session)
    assert check.result == "OUI"
    assert check.protected is False
    session.get.assert_called_once()
    assert session.get.call_args.kwargs["allow_redirects"] is False


def test_clickjacking_non_when_xfo_deny() -> None:
    session = MagicMock()
    response = MagicMock()
    response.status_code = 200
    response.headers = {"X-Frame-Options": "DENY"}
    session.get.return_value = response
    check = check_clickjacking("http://192.168.10.8:3000/", session=session)
    assert check.result == "NON"


def test_clickjacking_non_when_csp_frame_ancestors_none() -> None:
    session = MagicMock()
    response = MagicMock()
    response.status_code = 200
    response.headers = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
    session.get.return_value = response
    check = check_clickjacking("http://192.168.10.8:3000/", session=session)
    assert check.result == "NON"


def test_clickjacking_na_on_connection_error() -> None:
    session = MagicMock()
    session.get.side_effect = requests.ConnectionError("refused")
    check = check_clickjacking("http://192.168.10.8:3000/", session=session)
    assert check.result == "N.A."
