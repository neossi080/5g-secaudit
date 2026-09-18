"""Lecture UTF-8 des fichiers déposés dans raw_outputs/."""

from __future__ import annotations

from pathlib import Path


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def optional_text(directory: Path, filename: str) -> tuple[str | None, bool]:
    """Retourne (contenu, present). present=False si le fichier est absent."""
    path = directory / filename
    if not path.is_file():
        return None, False
    return read_text(path), True
