"""``agenttrust plugins list``."""

from __future__ import annotations

import json
import os
from typing import Annotated, Literal

import typer
from rich.console import Console
from rich.text import Text

from agenttrust_cli.messages import examples, text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, fail, make_console
from agenttrust_core.errors import DuplicatePluginError, PluginError
from agenttrust_core.plugins import PluginRecord, discover, load

_Format = Literal["text", "json"]


def register(app: typer.Typer) -> None:
    """Add ``list`` to ``app``."""
    app.command("list", help=text("plugins.list.help"), epilog=examples("plugins.list"))(
        list_plugins
    )


plugins_app = typer.Typer(
    name="plugins",
    help=text("plugins.help"),
    no_args_is_help=True,
    add_completion=False,
)


def list_plugins(
    output_format: Annotated[
        _Format, typer.Option("--format", help=text("option.format"))
    ] = "text",
    check: Annotated[bool, typer.Option("--check", help=text("plugins.list.check"))] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """List installed plugins. ``--check`` imports each one and reports a failure."""
    errors = make_console(no_color=no_color, stderr=True)
    try:
        records = discover()
    except Exception as error:
        raise fail(errors, text("plugins.list.unreadable", reason=type(error).__name__)) from error
    problems = _check(records) if check else {}
    body = _render(records, problems, fmt=output_format)
    _stdout(no_color=no_color).print(Text(body), end="")
    raise typer.Exit(EXIT_ERRORS if problems else EXIT_OK)


def _check(records: tuple[PluginRecord, ...]) -> dict[tuple[str, str], str]:
    """Load each plugin once. A duplicate is reported without importing it."""
    problems: dict[tuple[str, str], str] = {}
    seen: set[tuple[str, str]] = set()
    for record in records:
        key = (record.group, record.name)
        if key in seen:
            continue
        seen.add(key)
        if record.duplicates:
            owners = " and ".join(sorted((record.distribution, *record.duplicates)))
            problems[key] = str(
                DuplicatePluginError(
                    f"'{record.name}' in group '{record.group}' is provided by both {owners}"
                )
            )
            continue
        try:
            load(record.group, record.name)
        except PluginError as error:
            problems[key] = str(error)
    return problems


def _render(
    records: tuple[PluginRecord, ...],
    problems: dict[tuple[str, str], str],
    *,
    fmt: _Format,
) -> str:
    if fmt == "json":
        payload = [
            {
                "group": record.group,
                "name": record.name,
                "distribution": record.distribution,
                "version": record.version,
                "value": record.value,
                "consumed": record.consumed,
                "duplicates": list(record.duplicates),
                "error": problems.get((record.group, record.name)),
            }
            for record in records
        ]
        return json.dumps(payload, indent=2) + "\n"
    if not records:
        return text("plugins.list.none") + "\n"
    lines: list[str] = []
    current = ""
    for record in records:
        if record.group != current:
            current = record.group
            lines.append(
                record.group if record.consumed else text("plugins.list.unused", group=record.group)
            )
        status = ""
        if record.duplicates:
            status = text(
                "plugins.list.duplicate",
                distributions=" and ".join(record.duplicates),
            )
        lines.append(
            text(
                "plugins.list.row",
                name=record.name,
                distribution=record.distribution,
                version=record.version,
                value=record.value,
                status=status,
            )
        )
        error = problems.get((record.group, record.name))
        if error is not None and not record.duplicates:
            lines.append(text("plugins.list.failed", detail=error))
    return "\n".join(lines) + "\n"


def _stdout(*, no_color: bool) -> Console:
    plain = no_color or bool(os.environ.get("NO_COLOR"))
    return Console(highlight=False, color_system=None if plain else "auto", soft_wrap=True)


register(plugins_app)
