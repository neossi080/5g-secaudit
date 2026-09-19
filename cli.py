"""CLI 5g-secaudit — agrégation de sorties Kali, scoring, rapport tableau 3.4."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from core.guardrails import (
    CLI_AUTHORIZATION_FLAG,
    PublicTargetError,
    assert_rfc1918_target,
    resolve_active_test_gate,
)
from reporting.generate_report import generate

app = typer.Typer(help="Cadre d'évaluation 5G labo : parseurs + score + rapport (pas d'outils offensifs).")
console = Console()


@app.command()
def report(
    raw_outputs: Path = typer.Option(
        Path("raw_outputs"),
        "--raw-outputs",
        help="Dossier raw_outputs/<cœur>/*.txt",
    ),
    output: Path = typer.Option(Path("reports"), "--output", "-o", help="Dossier des rapports"),
    core: list[str] | None = typer.Option(
        None,
        "--core",
        help="Limiter à un cœur (répétable). Défaut : tous les sous-dossiers.",
    ),
    weights: Path | None = typer.Option(None, "--weights", help="scoring/weights.yaml"),
) -> None:
    """Agrège les fichiers déposés et écrit campaign.json, report.md, report.html."""
    if not raw_outputs.is_dir():
        raise typer.BadParameter(f"Dossier introuvable : {raw_outputs}")
    paths = generate(raw_outputs, output, cores=core or None, weights_path=weights)
    console.print(f"[green]Rapport écrit[/green] {paths['markdown']}")
    console.print(f"JSON {paths['json']}")
    console.print(f"HTML {paths['html']}")


@app.command()
def run(
    core: str = typer.Option(..., "--core", help="Nom du sous-dossier dans raw_outputs/"),
    profile: str = typer.Option("safe", "--profile", help="safe (parse seul). full réservé aux checks live ultérieurs."),
    output: Path = typer.Option(Path("reports"), "--output", "-o"),
    raw_outputs: Path = typer.Option(Path("raw_outputs"), "--raw-outputs"),
    i_am_authorized_to_test_this_target: bool = typer.Option(
        False,
        f"--{CLI_AUTHORIZATION_FLAG}",
        help="Requis plus tard pour des checks live ; ignoré en profile=safe.",
    ),
) -> None:
    """Profile safe : même chose que `report` pour un cœur. Aucun outil externe."""
    if profile not in {"safe", "full"}:
        raise typer.BadParameter("profile doit être safe ou full")
    gate = resolve_active_test_gate(cli_authorized=i_am_authorized_to_test_this_target)
    if profile == "full" and not gate.allowed:
        console.print(f"[yellow]{gate.reason}[/yellow] Profile full ramené à safe (parseurs uniquement).")
        profile = "safe"
    core_dir = raw_outputs / core
    if not core_dir.is_dir():
        raise typer.BadParameter(f"Pas de dossier {core_dir}")
    out = output / core
    paths = generate(raw_outputs, out, cores=[core])
    console.print(f"[green]{profile}[/green] rapport {paths['markdown']}")


@app.command()
def check_target(
    target: str = typer.Argument(..., help="IPv4 ou URL http://IPv4:port"),
) -> None:
    """Vérifie qu'une cible est RFC1918 (sans lancer de test)."""
    try:
        ip = assert_rfc1918_target(target)
    except PublicTargetError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)
    console.print(f"[green]OK RFC1918[/green] {ip}")


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())


if __name__ == "__main__":
    app()
