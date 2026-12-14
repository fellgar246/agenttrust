"""Check a file the CLI writes for others before it is written.

``report --output``, ``compare --output``, ``gate check --summary``/``--junit`` and
``benchmark run --output``
write files that leave the machine: a CI artifact, a job summary, a pull request
comment. Each one is scanned first, with the project's redaction settings and the
exact values of the secrets it loads. A possible secret stops the command with exit
code 2 and the file is not written. There is no option to skip the check; the
project's ``redaction:`` block is what tunes it.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from markupsafe import escape
from rich.console import Console
from rich.text import Text

from agenttrust_cli.messages import text
from agenttrust_cli.output import display_path, fail
from agenttrust_core.config import LoadedProject
from agenttrust_core.redaction import redactor_for
from agenttrust_core.redaction.detectors import (
    DetectorNotInstalledError,
    DetectorWithoutFindError,
)
from agenttrust_core.redaction.layered import RedactionRules
from agenttrust_core.redaction.scan import scan_text
from agenttrust_core.redaction.values import MIN_REDACTED_LENGTH, Redactor

__all__ = ["PublishCheck", "publish_check", "refuse_secrets"]


@dataclass(frozen=True, slots=True)
class PublishCheck:
    """What a file is scanned with. Without a project: the built-in detectors only."""

    rules: RedactionRules | None = None
    known: Redactor | None = None


def publish_check(
    project: LoadedProject | None, errors: Console, *, escaped_html: bool = False
) -> PublishCheck:
    """The project's redaction rules and loaded secrets, or the built-in detectors.

    Escaped HTML also recognizes the forms emitted by the template autoescaper.

    Raises:
        typer.Exit: a redaction detector the project lists cannot be loaded (exit 2).
    """
    if project is None:
        return PublishCheck()
    try:
        redactor = redactor_for(project)
    except (DetectorNotInstalledError, DetectorWithoutFindError) as error:
        raise fail(errors, text("traces.detector", name=error.name)) from None
    if escaped_html:
        redactor.values.add(
            *(
                str(escape(value))
                for value in project.secrets.values()
                if len(value) >= MIN_REDACTED_LENGTH
            )
        )
    return PublishCheck(rules=redactor.rules, known=redactor.values or None)


def refuse_secrets(
    check: PublishCheck, data: str | bytes, destination: Path, errors: Console
) -> None:
    """Stop before ``destination`` is written when ``data`` holds a possible secret.

    Each hit is printed with its line, column and kind, never the secret.

    Raises:
        typer.Exit: at least one hit (exit 2).
    """
    content = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
    shown = display_path(destination)
    hits = scan_text(content, shown, check.rules, check.known)
    if not hits:
        return
    for hit in hits:
        errors.print(
            Text(text("scan.hit", path=hit.path, line=hit.line, column=hit.column, kind=hit.kind))
        )
    raise fail(errors, text("publish.refused", path=shown), text("publish.refused.hint"))
