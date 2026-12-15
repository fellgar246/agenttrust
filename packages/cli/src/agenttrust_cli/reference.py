"""Regenerate the CLI reference from the installed application's command tree."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Final

from typer import _click
from typer.core import TyperArgument, TyperOption
from typer.main import get_command

from agenttrust_cli.main import TOP_LEVEL_COMMANDS, app
from agenttrust_cli.messages import text

REFERENCE: Final = Path("docs/reference/cli.md")


def _children(command: _click.Command, *, top_level: bool) -> dict[str, _click.Command]:
    children = getattr(command, "commands", {})
    order = dict.fromkeys((*TOP_LEVEL_COMMANDS, *children)) if top_level else children
    return {
        name: children[name] for name in order if name in children and not children[name].hidden
    }


def visible_commands(
    command: _click.Command, path: tuple[str, ...]
) -> Iterator[tuple[tuple[str, ...], _click.Command]]:
    """Yield the application, groups and commands in registration order."""
    yield path, command
    children = _children(command, top_level=len(path) == 1)
    for name, child in children.items():
        yield from visible_commands(child, (*path, name))


def command_examples(command: _click.Command) -> tuple[str, ...]:
    """Return the example lines carried by the command's help epilog."""
    lines = (command.epilog or "").splitlines()
    return tuple(line.strip() for line in lines[1:] if line.strip())


def _table_cell(value: str) -> str:
    return " ".join(value.split()).replace("|", r"\|").replace("<", "&lt;").replace(">", "&gt;")


def _default(parameter: TyperOption | TyperArgument) -> str:
    value = parameter.default
    if parameter.required:
        return "Required"
    if isinstance(parameter.show_default, str):
        value = parameter.show_default
    if value is None:
        return "—"
    if callable(value):
        return "Computed at runtime"
    if isinstance(value, Path):
        value = value.as_posix()
    elif isinstance(value, bool):
        value = str(value).lower()
    return f"`{value}`"


def _parameter_row(parameter: TyperOption | TyperArgument, ctx: _click.Context) -> str:
    if isinstance(parameter, TyperArgument):
        names = [parameter.display_name_raw + ("..." if parameter.nargs != 1 else "")]
        kind = parameter.display_type(ctx)
    else:
        names = [*parameter.opts, *parameter.secondary_opts]
        kind = "Flag" if parameter.is_flag else parameter.display_type(ctx)
    help_text = parameter.help or ""
    if parameter.multiple:
        kind += " (repeatable)"
    cells = (", ".join(f"`{name}`" for name in names), kind, _default(parameter), help_text)
    return "| " + " | ".join(_table_cell(cell) for cell in cells) + " |"


def _section(path: tuple[str, ...], command: _click.Command) -> list[str]:
    name = " ".join(path)
    level = "#" * max(2, len(path))
    with command.context_class(command, info_name=name, **command.context_settings) as ctx:
        params = [
            param
            for param in command.get_params(ctx)
            if isinstance(param, (TyperOption, TyperArgument)) and not param.hidden
        ]
        usage = [name, command.options_metavar]
        usage.extend(piece for param in params for piece in param.get_usage_pieces(ctx))
        if metavar := getattr(command, "subcommand_metavar", ""):
            usage.append(metavar)
        rows = [_parameter_row(param, ctx) for param in params]
    lines = [f"{level} `{name}`", "", "```text", " ".join(filter(None, usage)), "```", ""]
    if command.help:
        lines.extend([_table_cell(command.help), ""])
    if rows:
        lines.extend(
            [
                "| Argument or option | Type or values | Default | Help |",
                "| --- | --- | --- | --- |",
            ]
        )
        lines.extend(rows)
        lines.append("")
    children = _children(command, top_level=len(path) == 1)
    if children:
        lines.extend(["**Subcommands**", ""])
        for child in children:
            destination = "-".join((*path, child))
            lines.append(f"- [`{child}`](#{destination})")
        lines.append("")
    if commands := command_examples(command):
        lines.extend([f"**{text('examples.heading')}**", "", "```bash", *commands, "```", ""])
    return lines


def render_reference() -> str:
    """Generate the reference without reading Rich output or invoking commands."""
    entries = list(visible_commands(get_command(app), ("agenttrust",)))
    lines = ["# CLI reference", "", text("reference.generated"), "", "## Contents", ""]
    lines.extend(
        f"{'  ' * max(0, len(path) - 2)}- [`{' '.join(path)}`](#{'-'.join(path)})"
        for path, _command in entries
    )
    lines.append("")
    for path, command in entries:
        lines.extend(_section(path, command))
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None, *, destination: Path = REFERENCE) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help=text("reference.check"))
    args = parser.parse_args(argv)
    expected = render_reference().encode("utf-8")
    if args.check:
        if not destination.is_file() or destination.read_bytes() != expected:
            sys.stderr.write(text("reference.stale") + "\n")
            return 1
    else:
        destination.write_bytes(expected)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
