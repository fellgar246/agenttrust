"""``agenttrust policy``: check the policies of a project."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from agenttrust_cli.commands.validate import OutputFormat
from agenttrust_cli.messages import count, examples, text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, display_path, make_console
from agenttrust_cli.projects import open_project, print_issues, resolve_mode
from agenttrust_core.config import ValidateReport
from agenttrust_core.policy.cases import PolicyTestReport, run_policy_tests
from agenttrust_core.policy.packages import load_package, package_names

__all__ = ["policy_app", "policy_packages", "policy_test"]

policy_app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)


def policy_test(
    project: Annotated[
        Path | None, typer.Option("--project", help=text("option.project"), show_default=False)
    ] = None,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help=text("option.format"))
    ] = OutputFormat.TEXT,
    strict_env: Annotated[
        bool, typer.Option("--strict-env", help=text("option.strict_env"))
    ] = False,
    lenient_env: Annotated[
        bool, typer.Option("--lenient-env", help=text("option.lenient_env"))
    ] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    mode = resolve_mode(strict_env=strict_env, lenient_env=lenient_env)
    root, result = open_project(project, mode, make_console(no_color=no_color, stderr=True))
    if result.project is None:
        report = ValidateReport.from_issues(result.issues, files=len(result.files))
        if output_format is OutputFormat.JSON:
            sys.stdout.write(report.model_dump_json(indent=2) + "\n")
        else:
            print_issues(report, root, make_console(no_color=no_color))
        raise typer.Exit(EXIT_ERRORS)
    tested = run_policy_tests(result.project)
    if output_format is OutputFormat.JSON:
        sys.stdout.write(_json(tested) + "\n")
    else:
        _print(tested, root, make_console(no_color=no_color))
    raise typer.Exit(EXIT_OK if tested.ok else EXIT_ERRORS)


def policy_packages(
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    console = make_console(no_color=no_color)
    for name in package_names():
        console.print(text("policy.packages.set", name=name))
        for policy in load_package(name).policies:
            console.print(
                text(
                    "policy.packages.policy",
                    id=policy.id,
                    action=policy.action.value,
                    severity=policy.severity.value,
                    description=policy.description or "",
                )
            )
    raise typer.Exit(EXIT_OK)


policy_app.command("test", help=text("policy.test.help"), epilog=examples("policy.test"))(
    policy_test
)
policy_app.command(
    "packages", help=text("policy.packages.help"), epilog=examples("policy.packages")
)(policy_packages)


def _print(report: PolicyTestReport, root: Path, console: Console) -> None:
    for item in report.results:
        file = display_path(root / item.file)
        number = item.index + 1
        if item.ok:
            line = text("policy.test.passed", file=file, policy=item.policy_id, number=number)
        elif item.result == "error":
            line = text(
                "policy.test.error",
                file=file,
                policy=item.policy_id,
                number=number,
                reason=item.reason or "",
            )
        else:
            line = text(
                "policy.test.failed",
                file=file,
                policy=item.policy_id,
                number=number,
                expect=item.expect,
                result=item.result,
            )
        console.print(line)
    for untested in report.untested:
        file = display_path(root / untested.file)
        console.print(text("policy.test.untested", file=file, policy=untested.policy_id))
    failed = sum(not item.ok for item in report.results)
    passed = len(report.results) - failed
    if report.untested:
        missing = count("untested", len(report.untested))
        summary = text(
            "policy.test.summary_untested", passed=passed, failed=failed, untested=missing
        )
    else:
        summary = text("policy.test.summary", passed=passed, failed=failed)
    console.print(summary)


def _json(report: PolicyTestReport) -> str:
    payload = {
        "ok": report.ok,
        "results": [
            {
                "file": item.file,
                "policy_id": item.policy_id,
                "example": item.index + 1,
                "expect": item.expect,
                "result": item.result,
                "ok": item.ok,
                "reason": item.reason,
            }
            for item in report.results
        ],
        "untested": [{"file": item.file, "policy_id": item.policy_id} for item in report.untested],
    }
    return json.dumps(payload, indent=2)
