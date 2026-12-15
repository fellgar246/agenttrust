"""Entry point for the ``agenttrust`` command. User-facing text comes from ``messages``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Final

import typer
from rich.console import Console

import agenttrust_core
from agenttrust_cli import __version__
from agenttrust_cli.commands.attack import attack_app
from agenttrust_cli.commands.benchmark import benchmark_app
from agenttrust_cli.commands.cassettes import cassettes_app
from agenttrust_cli.commands.compare import compare
from agenttrust_cli.commands.drift import drift
from agenttrust_cli.commands.gate import gate_app
from agenttrust_cli.commands.gc import gc
from agenttrust_cli.commands.init import init
from agenttrust_cli.commands.judge import judge_app
from agenttrust_cli.commands.plugins import plugins_app
from agenttrust_cli.commands.policy import policy_app
from agenttrust_cli.commands.quarantine import quarantine_app
from agenttrust_cli.commands.report import report
from agenttrust_cli.commands.run import run
from agenttrust_cli.commands.runs import runs_app
from agenttrust_cli.commands.scan import scan
from agenttrust_cli.commands.tag import tag_app
from agenttrust_cli.commands.traces import traces_app
from agenttrust_cli.commands.validate import validate
from agenttrust_cli.logs import configure_logging
from agenttrust_cli.messages import examples, text

app = typer.Typer(
    name="agenttrust",
    help=text("app.help"),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,  # never dump local variables (may hold secrets)
)
TOP_LEVEL_COMMANDS: Final[dict[str, typer.Typer | Callable[..., None]]] = {
    "init": init,
    "validate": validate,
    "policy": policy_app,
    "plugins": plugins_app,
    "run": run,
    "judge": judge_app,
    "cassettes": cassettes_app,
    "benchmark": benchmark_app,
    "attack": attack_app,
    "report": report,
    "compare": compare,
    "drift": drift,
    "gate": gate_app,
    "quarantine": quarantine_app,
    "tag": tag_app,
    "scan": scan,
    "traces": traces_app,
    "runs": runs_app,
    "gc": gc,
}


def _register_top_level_commands() -> None:
    for name, command in TOP_LEVEL_COMMANDS.items():
        if isinstance(command, typer.Typer):
            app.add_typer(command, name=name, help=text(f"{name}.help"))
        else:
            app.command(name, help=text(f"{name}.help"), epilog=examples(name))(command)


_register_top_level_commands()

_console = Console()


def _version_callback(value: bool) -> None:
    if value:
        _console.print(text("app.version", cli=__version__, core=agenttrust_core.__version__))
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help=text("option.version"),
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """AgentTrust command line interface."""
    configure_logging()
