"""``agenttrust attack run``: the same plan as ``run --campaign``, without clean trials."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from agenttrust_cli.commands.run import execute
from agenttrust_cli.messages import text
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
