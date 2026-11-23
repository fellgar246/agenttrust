"""The project's ``.env`` file: ``NAME=value`` lines read without touching ``os.environ``.

Grammar, one assignment per line:

- ``NAME=value`` or ``export NAME=value``; spaces around ``=`` are allowed
- ``NAME`` is ``[A-Za-z_][A-Za-z0-9_]*``
- unquoted values end at `` #`` (a comment) and are stripped
- ``'single quoted'`` values are literal
- ``"double quoted"`` values accept the escapes ``\\n``, ``\\t``, ``\\r``, ``\\"`` and ``\\\\``
- blank lines and lines starting with ``#`` are ignored

Values are never expanded: ``${OTHER}`` inside ``.env`` stays as written. A name set
twice keeps its last value. Invalid lines are reported without their content, because
they may hold a secret.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from agenttrust_core.config.diagnostics import ConfigIssue, IssueCode

__all__ = ["DOTENV_FILE", "DotEnv", "parse_dotenv", "read_dotenv"]

DOTENV_FILE: Final = ".env"

_ASSIGNMENT: Final = re.compile(
    r"^\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<value>.*?)\s*$"
)
_ESCAPES: Final = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}


@dataclass(frozen=True, slots=True)
class DotEnv:
    values: dict[str, str] = field(default_factory=dict)
    issues: tuple[ConfigIssue, ...] = ()


class _LineError(Exception):
    pass


def _double_quoted(text: str) -> tuple[str, str]:
    """Parse ``"…"`` at the start of ``text``; return the value and what follows."""
    out: list[str] = []
    index = 1
    while index < len(text):
        char = text[index]
        if char == '"':
            return "".join(out), text[index + 1 :]
        if char == "\\":
            escaped = text[index + 1 : index + 2]
            if escaped not in _ESCAPES:
                raise _LineError("unknown escape in a double-quoted value")
            out.append(_ESCAPES[escaped])
            index += 2
            continue
        out.append(char)
        index += 1
    raise _LineError("double-quoted value is not closed on the same line")


def _value(raw: str) -> str:
    if raw.startswith('"'):
        value, rest = _double_quoted(raw)
    elif raw.startswith("'"):
        close = raw.find("'", 1)
        if close == -1:
            raise _LineError("single-quoted value is not closed on the same line")
        value, rest = raw[1:close], raw[close + 1 :]
    else:
        comment = re.search(r"\s#", raw)
        return (raw[: comment.start()] if comment else raw).strip()
    rest = rest.strip()
    if rest and not rest.startswith("#"):
        raise _LineError("unexpected text after a quoted value")
    return value


def parse_dotenv(text: str, *, file: str = DOTENV_FILE) -> DotEnv:
    """Parse ``.env`` text. Never raises for bad lines: they become ``CFG-W05`` issues."""
    values: dict[str, str] = {}
    issues: list[ConfigIssue] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ASSIGNMENT.match(line)
        try:
            if match is None:
                raise _LineError("expected NAME=value")
            values[match.group("name")] = _value(match.group("value"))
        except _LineError as error:
            issues.append(
                ConfigIssue(
                    code=IssueCode.INVALID_DOTENV_LINE,
                    severity="warning",
                    file=file,
                    line=number,
                    column=1,
                    message=f"line ignored: {error}",
                    suggestion="write NAME=value, quoting values that contain spaces or '#'",
                )
            )
    return DotEnv(values=values, issues=tuple(issues))


def read_dotenv(path: Path, *, max_bytes: int, file: str = DOTENV_FILE) -> DotEnv:
    """Read and parse ``path``; a missing file is an empty ``.env``."""
    try:
        with path.open("rb") as stream:
            data = stream.read(max_bytes + 1)
    except FileNotFoundError:
        return DotEnv()
    if len(data) > max_bytes:
        issue = ConfigIssue(
            code=IssueCode.LIMIT_EXCEEDED,
            severity="error",
            file=file,
            message=f"file is larger than {max_bytes} bytes and was not read",
            suggestion="keep only NAME=value lines in .env",
        )
        return DotEnv(issues=(issue,))
    return parse_dotenv(data.decode("utf-8", errors="replace").removeprefix("\ufeff"), file=file)
