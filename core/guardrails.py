"""Garde-fous : plages RFC1918 uniquement, et double confirmation pour les tests actifs.

Les modules offensifs (brute force, injection en écriture, DoS) ne sont pas
implémentés dans cette V1. Le portail d'autorisation sert néanmoins de
contrat unique : sans le flag CLI *et* LAB_AUTHORIZATION=confirmed, tout
appelant doit rester en mode dry-run (aucune commande externe).

Le contrôle d'en-têtes HTTP (clickjacking) n'exige que RFC1918, pas ce portail.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, ip_address
from typing import Mapping
from urllib.parse import urlparse

RFC1918_NETWORKS: tuple[IPv4Network, ...] = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)

LAB_AUTHORIZATION_ENV = "LAB_AUTHORIZATION"
LAB_AUTHORIZATION_EXPECTED = "confirmed"
CLI_AUTHORIZATION_FLAG = "i-am-authorized-to-test-this-target"

# IPv4 littéral, éventuellement suivi de :port
_IPV4_WITH_OPTIONAL_PORT = re.compile(
    r"^(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?$"
)


class PublicTargetError(ValueError):
    """La cible n'est pas une IPv4 privée RFC1918."""


@dataclass(frozen=True)
class ActiveTestGate:
    """Décision d'autorisation pour un test *actif* (disruptif)."""

    allowed: bool
    dry_run: bool
    cli_flag_present: bool
    env_confirmed: bool
    reason: str

    def require_or_dry_run(self) -> bool:
        """True si l'appelant peut exécuter ; False s'il doit seulement journaliser."""
        return self.allowed


def is_rfc1918(address: IPv4Address | str) -> bool:
    """True si l'adresse IPv4 appartient à 10/8, 172.16/12 ou 192.168/16."""
    ip = address if isinstance(address, IPv4Address) else ip_address(str(address))
    if not isinstance(ip, IPv4Address):
        return False
    return any(ip in network for network in RFC1918_NETWORKS)


def extract_ipv4(target: str) -> IPv4Address:
    """Extrait une IPv4 littérale depuis une IP, host:port ou URL http(s).

    Les noms d'hôte (ex. example.com) sont refusés : la résolution DNS
    pourrait pointer vers une adresse publique.
    """
    raw = (target or "").strip()
    if not raw:
        raise PublicTargetError("Cible vide : une IPv4 privée RFC1918 est requise.")

    candidate = raw
    if "://" in raw:
        parsed = urlparse(raw)
        candidate = parsed.hostname or ""
    elif raw.startswith("["):
        raise PublicTargetError(
            f"Cible refusée ({target!r}) : IPv6 non acceptée, uniquement IPv4 RFC1918."
        )

    match = _IPV4_WITH_OPTIONAL_PORT.match(candidate)
    if not match:
        raise PublicTargetError(
            f"Cible refusée ({target!r}) : fournir une IPv4 littérale "
            "(ex. 192.168.10.8 ou http://192.168.10.8:9999), pas un nom d'hôte."
        )

    try:
        ip = ip_address(match.group("ip"))
    except ValueError as exc:
        raise PublicTargetError(
            f"Cible refusée ({target!r}) : octet IPv4 invalide."
        ) from exc

    if not isinstance(ip, IPv4Address):
        raise PublicTargetError(
            f"Cible refusée ({target!r}) : IPv6 non acceptée, uniquement IPv4 RFC1918."
        )
    return ip


def assert_rfc1918_target(target: str) -> IPv4Address:
    """Valide que la cible est une IPv4 RFC1918 ; sinon lève PublicTargetError."""
    ip = extract_ipv4(target)
    if not is_rfc1918(ip):
        raise PublicTargetError(
            f"Cible refusée ({ip}) : hors plages privées RFC1918 "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). "
            "Ce cadre n'opère que sur un laboratoire isolé."
        )
    return ip


def _env_is_confirmed(environ: Mapping[str, str]) -> bool:
    value = environ.get(LAB_AUTHORIZATION_ENV, "")
    return value.strip() == LAB_AUTHORIZATION_EXPECTED


def resolve_active_test_gate(
    *,
    cli_authorized: bool,
    environ: Mapping[str, str] | None = None,
) -> ActiveTestGate:
    """Double confirmation : flag CLI ET variable d'environnement.

    Sans les deux, dry_run=True (aucune exécution d'outil externe).
    """
    env = environ if environ is not None else os.environ
    cli = bool(cli_authorized)
    env_ok = _env_is_confirmed(env)

    if cli and env_ok:
        return ActiveTestGate(
            allowed=True,
            dry_run=False,
            cli_flag_present=True,
            env_confirmed=True,
            reason="Autorisation labo confirmée (flag CLI + LAB_AUTHORIZATION=confirmed).",
        )

    missing: list[str] = []
    if not cli:
        missing.append(f"--{CLI_AUTHORIZATION_FLAG}")
    if not env_ok:
        missing.append(f"{LAB_AUTHORIZATION_ENV}={LAB_AUTHORIZATION_EXPECTED}")

    return ActiveTestGate(
        allowed=False,
        dry_run=True,
        cli_flag_present=cli,
        env_confirmed=env_ok,
        reason=(
            "Mode dry-run : confirmation incomplète "
            f"(manque {', '.join(missing)}). Aucune commande externe ne sera exécutée."
        ),
    )
