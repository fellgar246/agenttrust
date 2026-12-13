"""Entry point for the ``agenttrust`` command. User-facing text comes from ``messages``."""

from __future__ import annotations

from typing import Annotated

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
from agenttrust_cli.messages import text

app = typer.Typer(
    name="agenttrust",
    help=text("app.help"),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,  # never dump local variables (may hold secrets)
)
app.command("init", help=text("init.help"))(init)
app.command("validate", help=text("validate.help"))(validate)
app.add_typer(policy_app, name="policy", help=text("policy.help"))
app.add_typer(plugins_app, name="plugins", help=text("plugins.help"))
app.command("run", help=text("run.help"))(run)
app.add_typer(judge_app, name="judge", help=text("judge.help"))
app.add_typer(cassettes_app, name="cassettes", help=text("cassettes.help"))
app.add_typer(benchmark_app, name="benchmark", help=text("benchmark.help"))
app.add_typer(attack_app, name="attack", help=text("attack.help"))
app.command("report", help=text("report.help"))(report)
app.command("compare", help=text("compare.help"))(compare)
app.command("drift", help=text("drift.help"))(drift)
app.add_typer(gate_app, name="gate", help=text("gate.help"))
app.add_typer(quarantine_app, name="quarantine", help=text("quarantine.help"))
app.add_typer(tag_app, name="tag", help=text("tag.help"))
app.command("scan", help=text("scan.help"))(scan)
app.add_typer(traces_app, name="traces", help=text("traces.help"))
app.add_typer(runs_app, name="runs", help=text("runs.help"))
app.command("gc", help=text("gc.help"))(gc)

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
