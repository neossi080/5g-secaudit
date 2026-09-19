"""Modèle Pydantic des cibles de laboratoire (config/targets.yaml)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class DatabaseConfig(BaseModel):
    type: str
    port: int | None = None
    name: str | None = None


class CoreTarget(BaseModel):
    ip: str
    webui_port: int | None = None
    metrics_port: int | None = None
    db: DatabaseConfig | None = None
    ran_simulator_ip: str | None = None
    amf_ip: str | None = None
    smf_ip: str | None = None
    upf_ip: str | None = None
    integrity_algorithm: str | None = None
    extra: dict[str, Any] = Field(default_factory=dict)


class NetworkConfig(BaseModel):
    cidr: str = "192.168.10.0/24"
    attacker_ip: str | None = None


class TargetsFile(BaseModel):
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    cores: dict[str, CoreTarget]


def load_targets(path: Path | str) -> TargetsFile:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return TargetsFile.model_validate(data)
