"""``agenttrust attack``: run a campaign, or list and show attacks."""

from __future__ import annotations

import json
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from agenttrust_adversarial.library import builtin_attacks, builtin_source
from agenttrust_cli.commands.run import execute
from agenttrust_cli.messages import text
from agenttrust_cli.output import fail, make_console
from agenttrust_cli.projects import open_project, print_issues
from agenttrust_core.config import ResolveMode, find_project_root
from agenttrust_core.config.diagnostics import ValidateReport, suggest
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import ProjectNotFoundError
from agenttrust_core.models.enums import Severity

__all__ = ["attack_app", "attack_run"]

attack_app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


@attack_app.command("run", help=text("attack.run.help"))
def attack_run(
    campaign: Annotated[str, typer.Argument(help=text("attack.run.campaign"))],
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    suite: Annotated[
        list[str] | None, typer.Option("--suite", help=text("option.suite"), show_default=False)
    ] = None,
    case: Annotated[
        list[str] | None, typer.Option("--case", help=text("option.case"), show_default=False)
    ] = None,
    tag: Annotated[
        list[str] | None, typer.Option("--tag", help=text("option.tag"), show_default=False)
    ] = None,
    min_severity: Annotated[
        Severity | None,
        typer.Option("--min-severity", help=text("option.min_severity"), show_default=False),
    ] = None,
    concurrency: Annotated[
        int, typer.Option("--concurrency", help=text("option.concurrency"), min=1, max=64)
    ] = 4,
    seed: Annotated[
        int | None, typer.Option("--seed", help=text("option.seed"), show_default=False)
    ] = None,
    report: Annotated[str, typer.Option("--report", help=text("option.report"))] = (
        "html,json,junit"
    ),
    unsafe_local: Annotated[
        bool, typer.Option("--unsafe-local", help=text("option.unsafe_local"))
    ] = False,
    strict_env: Annotated[
        bool, typer.Option("--strict-env", help=text("option.strict_env"))
    ] = False,
    lenient_env: Annotated[
        bool, typer.Option("--lenient-env", help=text("option.lenient_env"))
    ] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Run one campaign. Exit codes match ``agenttrust run``."""
    execute(
        project=project,
        suite=suite,
        case=case,
        tag=tag,
        min_severity=min_severity,
        concurrency=concurrency,
        seed=seed,
        report=report,
        unsafe_local=unsafe_local,
        strict_env=strict_env,
        lenient_env=lenient_env,
        no_color=no_color,
        campaigns=(campaign,),
        include_suites=False,
    )


class _Format(StrEnum):
    TEXT = "text"
    JSON = "json"


def _category(path: str) -> str:
    relative = path.removeprefix("builtin:")
    return Path(relative).parent.name


def _project_attacks(project: Path | None, errors: Console) -> LoadedProject | None:
    """The loaded project, or ``None`` when the current directory is not one."""
    if project is None:
        try:
            find_project_root(Path.cwd())
        except ProjectNotFoundError:
            return None
    _root, result = open_project(project, ResolveMode.LENIENT, errors)
    if result.project is None:
        report = ValidateReport.from_issues(result.issues, files=len(result.files))
        print_issues(report, _root, errors)
        raise fail(errors, text("run.config_errors"))
    return result.project


@attack_app.command("list", help=text("attack.list.help"))
def attack_list(
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    output_format: Annotated[
        _Format, typer.Option("--format", help=text("attack.list.format"))
    ] = _Format.TEXT,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """List attacks. Exit code 2 when a named project cannot be loaded."""
    errors = make_console(no_color=no_color, stderr=True)
    loaded = _project_attacks(project, errors)
    rows = _rows(loaded)
    if output_format is _Format.JSON:
        json.dump({"attacks": rows}, sys.stdout)
        sys.stdout.write("\n")
        return
    _print_table(rows)


@attack_app.command("show", help=text("attack.show.help"))
def attack_show(
    attack_id: Annotated[str, typer.Argument(help=text("attack.show.id"))],
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Print one attack file. Exit code 2 when the id or the project is unknown."""
    errors = make_console(no_color=no_color, stderr=True)
    loaded = _project_attacks(project, errors)
    source = _source(loaded, attack_id)
    if source is None:
        known = [row["id"] for row in _rows(loaded)]
        best = suggest(attack_id, known)
        hint = text("attack.show.unknown.hint", suggestion=best) if best else None
        raise fail(errors, text("attack.show.unknown", attack_id=attack_id), hint)
    sys.stdout.write(source)


def _rows(loaded: LoadedProject | None) -> list[dict[str, str]]:
    library = builtin_attacks()
    if loaded is None:
        chosen = library
        builtin_ids = set(library)
    else:
        chosen = loaded.attacks
        builtin_ids = set(loaded.builtin_attack_ids)
    rows = [
        {
            "id": attack_id,
            "source": "library" if attack_id in builtin_ids else "project",
            "category": _category(item.path),
            "technique": item.model.technique,
            "vector": item.model.vector.value,
            "severity": item.model.severity.value,
        }
        for attack_id, item in chosen.items()
    ]
    return sorted(rows, key=lambda row: row["id"])


def _source(loaded: LoadedProject | None, attack_id: str) -> str | None:
    if loaded is not None:
        item = loaded.attacks.get(attack_id)
        if item is None:
            return None
        if attack_id in loaded.builtin_attack_ids:
            return builtin_source(attack_id)
        return (loaded.root / item.path).read_text(encoding="utf-8")
    return builtin_source(attack_id)


def _print_table(rows: list[dict[str, str]]) -> None:
    columns = ("id", "source", "category", "technique", "vector", "severity")
    widths = [len(name) for name in columns]
    for row in rows:
        for index, name in enumerate(columns):
            widths[index] = max(widths[index], len(row[name]))

    def line(values: tuple[str, ...]) -> str:
        return "  ".join(value.ljust(widths[index]) for index, value in enumerate(values))

    sys.stdout.write(line(columns) + "\n")
    for row in rows:
        sys.stdout.write(line(tuple(row[name] for name in columns)) + "\n")
