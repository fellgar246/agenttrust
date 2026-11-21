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
        # environment errors (exit code 2)
        "error.prefix": "error: ",
        "error.project_not_found": "no agenttrust.yaml found in {path} or any parent directory",
        "error.project_not_found.hint": (
            "  hint: create agenttrust.yaml at the root of your project (examples/quickstart "
            "has a complete one), or point to it with --project PATH"
        ),
        "error.unreadable": "cannot read {path}: {reason}",
    }
)


def text(key: str, **values: object) -> str:
    """The catalog text for ``key``, with ``values`` filled in."""
    return CATALOG[key].format(**values)


def count(kind: str, n: int) -> str:
    """``1 error``, ``2 errors``… for ``kind`` in ``error``, ``warning`` and ``file``."""
    return text(f"count.{kind}.{'one' if n == 1 else 'other'}", n=n)
