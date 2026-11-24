"""Every user-facing text of the CLI, in one catalog so it can be translated later.

Presentation code never writes text directly: it asks for a key with ``text()`` or
``count()``. All texts are English.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

__all__ = ["CATALOG", "count", "text"]

CATALOG: Final[Mapping[str, str]] = MappingProxyType(
    {
        # application
        "app.help": "Test, attack, evaluate and gate AI agents before production.",
        "app.version": "agenttrust {cli} (core {core})",
        "option.version": "Show the version and exit.",
        # validate
        "validate.help": (
            "Check the project configuration: YAML syntax, fields, references between "
            "files and referenced files. Exit code 0 when there are no errors (warnings "
            "are allowed), 1 when there are errors, 2 when the project cannot be read."
        ),
        "option.project": (
            "Project directory, or any directory inside it. Default: search upwards from "
            "the current directory."
        ),
        "option.format": "Output format: 'text' for people, 'json' for CI and tools.",
        "option.strict_env": "Treat unset variables as errors (default when CI=true).",
        "option.lenient_env": "Treat unset variables as warnings (default outside CI).",
        "option.no_color": "Do not use colors or other terminal styles.",
        "validate.env_conflict": "use either --strict-env or --lenient-env, not both",
        "issue.location": "{file}:{line}:{column}: ",
        "issue.file": "{file}: ",
        "issue.hint": "  hint: {suggestion}",
        "severity.error": "error",
        "severity.warning": "warning",
        "severity.info": "note",
        "summary": "{errors}, {warnings} in {files}",
        "count.error.one": "1 error",
        "count.error.other": "{n} errors",
        "count.warning.one": "1 warning",
        "count.warning.other": "{n} warnings",
        "count.file.one": "1 file",
        "count.file.other": "{n} files",
        # init
        "init.help": (
            "Create a project with a valid example configuration, a .gitignore that keeps "
            "results and .env files out of git, and a pre-commit hook that blocks commits "
            "containing secrets. Existing example files are kept unless --force is given; "
            ".env is never created or read. Exit code 0 when done, 1 when the secret "
            "scanner could not be added, 2 when files cannot be written."
        ),
        "init.directory": "Project directory, created if missing. Default: the current directory.",
        "option.force": (
            "Overwrite the example files if they exist. .gitignore and "
            ".pre-commit-config.yaml are always completed, never overwritten."
        ),
        "init.action.created": "created",
        "init.action.overwritten": "overwritten",
        "init.action.kept": "kept",
        "init.action.updated": "updated",
        "init.action.unchanged": "unchanged",
        "init.action.invalid": "not updated",
        "init.added": " (added {rules})",
        "init.invalid": "could not add the secret scanner to {path}: {reason}",
        "init.invalid.hint": "  hint: fix {path} and add this entry under 'repos:'",
        "init.next": "Next steps:",
        "init.next.cd": "  cd {path}",
        "init.next.env": "  cp .env.example .env       # then set your values; git ignores .env",
        "init.next.precommit": "  pre-commit install         # block commits that contain secrets",
        "init.next.validate": "  agenttrust validate",
        # run summary
        "run.summary.completed": "Run completed",
        "run.summary.failed": "Run failed",
        "run.summary.cancelled": "Run cancelled",
        "run.summary.other": "Run {status}",
        "run.summary.trials": ": {passed} of {counted} trials passed",
        "run.summary.errors": ", {count} did not run because the platform failed",
        "run.summary.suite": "  {suite}: {passed}/{counted} passed",
        "run.summary.latency": ", p95 latency {latency}",
        "run.summary.findings": "Findings: {findings}, policy violations: {violations}",
        "run.summary.severity": " ({breakdown})",
        "run.summary.warning": "warning: {message}",
        "run.summary.report": "Report: {path}",
        # environment errors (exit code 2)
        "error.prefix": "error: ",
        "error.project_not_found": "no agenttrust.yaml found in {path} or any parent directory",
        "error.project_not_found.hint": (
            "  hint: create a project with 'agenttrust init', or point to it with --project PATH"
        ),
        "error.unreadable": "cannot read {path}: {reason}",
        "error.unwritable": "cannot write {path}: {reason}",
    }
)


def text(key: str, **values: object) -> str:
    """The catalog text for ``key``, with ``values`` filled in."""
    return CATALOG[key].format(**values)


def count(kind: str, n: int) -> str:
    """``1 error``, ``2 errors``… for ``kind`` in ``error``, ``warning`` and ``file``."""
    return text(f"count.{kind}.{'one' if n == 1 else 'other'}", n=n)
