"""``agenttrust tag``: point a name at a run, and list those names."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from agenttrust_cli.messages import examples, text
from agenttrust_cli.output import EXIT_OK, display_path, fail, make_console
from agenttrust_cli.projects import open_project
from agenttrust_core.config import ResolveMode
from agenttrust_core.errors import CorruptRecordError, InvalidObjectKeyError, RunNotFoundError
from agenttrust_core.models.ids import is_valid_id
from agenttrust_core.store import open_local_store
from agenttrust_core.store.layout import store_root

__all__ = ["tag_app", "tag_list", "tag_set"]

tag_app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


def tag_set(
    name: Annotated[str, typer.Argument(help=text("tag.set.name"), metavar="NAME")],
    run_id: Annotated[str, typer.Argument(help=text("tag.set.run"), metavar="RUN")],
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    if run_id.startswith("run:"):
        run_id = run_id.removeprefix("run:")
    if not is_valid_id(run_id, "run"):
        raise fail(errors, text("tag.set.bad_run", run_id=run_id))
    root, _result = open_project(project, ResolveMode.LENIENT, errors)
    directory = store_root(root)
    if not directory.is_dir():
        raise fail(errors, text("compare.no_runs", path=display_path(directory)))
    try:
        open_local_store(root).set_tag(name, run_id)
    except (InvalidObjectKeyError, RunNotFoundError, CorruptRecordError) as error:
        raise fail(errors, str(error)) from None
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unwritable", path=path, reason=error.strerror)) from None
    make_console(no_color=no_color).print(text("tag.set.done", name=name, run_id=run_id))
    raise typer.Exit(EXIT_OK)


def tag_list(
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    errors = make_console(no_color=no_color, stderr=True)
    root, _result = open_project(project, ResolveMode.LENIENT, errors)
    directory = store_root(root)
    if not directory.is_dir():
        raise fail(errors, text("compare.no_runs", path=display_path(directory)))
    try:
        tags = open_local_store(root).list_tags()
    except (InvalidObjectKeyError, CorruptRecordError) as error:
        raise fail(errors, str(error)) from None
    except OSError as error:
        path = error.filename or directory
        raise fail(errors, text("error.unreadable", path=path, reason=error.strerror)) from None
    console = make_console(no_color=no_color)
    for name, run_id in tags:
        console.print(text("tag.list.line", name=name, run_id=run_id))
    raise typer.Exit(EXIT_OK)


tag_app.command("set", help=text("tag.set.help"), epilog=examples("tag.set"))(tag_set)
tag_app.command("list", help=text("tag.list.help"), epilog=examples("tag.list"))(tag_list)
