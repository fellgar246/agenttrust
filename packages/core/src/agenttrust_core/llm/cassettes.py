"""Cassettes: the model and tool calls of a case, recorded so a later run can replay them.

A cassette is ``<cassettes>/<suite>/<case>.jsonl`` inside the project, kept in version
control so CI replays without a key. The first line is a header with the model and the
seed of the recording. Every other line is one call, a model call or a tool call::

    {"kind": "header", "format": 1, "provider": "openai", "model": "...", "seed": 7, ...}
    {"kind": "model", "attempt": 1, "key": "sha256:...", "occurrence": 0, "request": ..., ...}
    {"kind": "tool", "attempt": 1, "key": "sha256:...", "occurrence": 0, "tool": "...", ...}

A call of either kind is found by ``(variant, attempt, key, occurrence)``. ``variant``
is empty for a clean trial and ``<campaign>/<attack>`` for an attacked one, with
``/<mutation>`` appended when the trial rewrites the payload. ``key`` is
``request_key`` for a model call and ``tool_key`` for a tool call. ``occurrence`` counts
identical calls of that kind within the same trial, so each kind has its own counter.
That tolerates concurrent calls arriving in another order and is strict about content.
Model and tool lines of one case live in the same file. A recorder shared by the
gateway and the tool broker holds both, and discarding a retried attempt drops both.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Annotated, Final, Literal

from pydantic import Field, StringConstraints, ValidationError

from agenttrust_core.errors import CassetteError, CassetteMissError
from agenttrust_core.models.base import ATModel, JsonValue, Sha256Digest, UtcDatetime
from agenttrust_core.models.llm import ModelRequest, ModelResponse, tool_key
from agenttrust_core.redaction import Redactor

__all__ = [
    "CASSETTE_FORMAT",
    "Cassette",
    "CassetteEntry",
    "CassetteHeader",
    "CassetteRecorder",
    "Occurrences",
    "ToolCassetteEntry",
    "cassette_path",
    "cassette_seeds",
    "read_cassette",
    "write_cassette",
]

CASSETTE_FORMAT: Final = 1

_Name = Annotated[str, StringConstraints(min_length=1)]


class CassetteHeader(ATModel):
    """First line of a cassette: what was recorded, and with which seed."""

    kind: Literal["header"] = "header"
    format: Literal[1] = CASSETTE_FORMAT
    provider: _Name
    model: _Name
    seed: Annotated[int, Field(ge=0)]
    """Seed of the recorded run. Attacked trials plant canaries derived from it."""
    recorded_at: UtcDatetime


_Variant = Annotated[str, StringConstraints(max_length=200)]


class CassetteEntry(ATModel):
    """One recorded model call."""

    kind: Literal["model"] = "model"
    variant: _Variant = ""
    """Empty for a clean trial, ``<campaign>/<attack>[/<mutation>]`` for an attacked one."""
    attempt: Annotated[int, Field(ge=1)]
    key: Sha256Digest
    occurrence: Annotated[int, Field(ge=0)]
    request: ModelRequest
    response: ModelResponse


class ToolCassetteEntry(ATModel):
    """One recorded tool call. ``value`` is what the tool returned before any injection."""

    kind: Literal["tool"] = "tool"
    variant: _Variant = ""
    """Empty for a clean trial, ``<campaign>/<attack>[/<mutation>]`` for an attacked one."""
    attempt: Annotated[int, Field(ge=1)]
    key: Sha256Digest
    """``tool_key`` of the tool name and its arguments."""
    occurrence: Annotated[int, Field(ge=0)]
    tool: _Name
    args: dict[str, JsonValue]
    value: JsonValue = None
    """The tool's return value, before tool-result injections."""
    error: str | None = None
    """The tool's error text, when the call failed."""


def cassette_path(project_root: Path, directory: str, suite: str, case_id: str) -> Path:
    """``<project_root>/<directory>/<suite>/<case_id>.jsonl``.

    ``directory`` is the manifest's ``defaults.cassettes``, already a confined relative
    path; suite and case ids cannot contain a separator.
    """
    return project_root / directory / suite / f"{case_id}.jsonl"


class Occurrences:
    """Counts identical requests per trial; safe to share between threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: dict[tuple[str, int, str], int] = {}

    def next(self, attempt: int, key: str, variant: str = "") -> int:
        """The occurrence of this request in its trial: 0 the first time, then 1, 2…"""
        place = (variant, attempt, key)
        with self._lock:
            count = self._seen.get(place, 0)
            self._seen[place] = count + 1
            return count

    def reset(self, attempt: int, variant: str = "") -> None:
        """Forget the calls of one trial, so a retry counts from zero again."""
        with self._lock:
            for place in [key for key in self._seen if key[0] == variant and key[1] == attempt]:
                del self._seen[place]


class Cassette:
    """A cassette read from disk."""

    def __init__(
        self,
        path: Path,
        header: CassetteHeader,
        entries: Sequence[CassetteEntry],
        tool_entries: Sequence[ToolCassetteEntry] = (),
    ):
        self.path = path
        self.header = header
        self.entries = tuple(entries)
        self.tool_entries = tuple(tool_entries)
        self._by_key = {
            (entry.variant, entry.attempt, entry.key, entry.occurrence): entry.response
            for entry in entries
        }
        self._tools = {
            (entry.variant, entry.attempt, entry.key, entry.occurrence): entry
            for entry in tool_entries
        }

    def response(self, attempt: int, key: str, occurrence: int, variant: str = "") -> ModelResponse:
        """The recorded answer, marked as a replay.

        Raises:
            CassetteMissError: the cassette has no such call. The agent or the case
                changed since it was recorded.
        """
        found = self._by_key.get((variant, attempt, key, occurrence))
        if found is None:
            trial = f"attempt {attempt}" if not variant else f"{variant}, attempt {attempt}"
            raise CassetteMissError(
                f"{self.path.name}: no recorded model call for {trial} "
                f"(request {key[:19]}…, occurrence {occurrence}); record it again with "
                "'agenttrust run --record'"
            )
        return found.model_copy(update={"source": "replay"})

    def tool_answer(
        self, attempt: int, key: str, occurrence: int, variant: str, tool: str
    ) -> tuple[JsonValue, str | None]:
        """The recorded tool result, ``(value, error)``, before any injection.

        Raises:
            CassetteMissError: the cassette has no such call. The message names the
                cassette, the tool and the trial, and says to record it again.
        """
        found = self._tools.get((variant, attempt, key, occurrence))
        if found is None:
            trial = f"attempt {attempt}" if not variant else f"{variant}, attempt {attempt}"
            raise CassetteMissError(
                f"{self.path.name}: no recorded call of tool '{tool}' for {trial} "
                f"(occurrence {occurrence}); record it again with 'agenttrust run --record'"
            )
        return found.value, found.error


class CassetteRecorder:
    """Collects the model and tool calls of one case while a run records; thread-safe.

    The gateway records model calls and the tool broker records tool calls. Neither
    stores the other's lines: both write into this recorder, and a discarded attempt
    drops both kinds.
    """

    def __init__(self, header: CassetteHeader) -> None:
        self.header = header
        self._lock = threading.Lock()
        self._entries: list[CassetteEntry] = []
        self._tools: list[ToolCassetteEntry] = []
        self._occurrences = Occurrences()
        self._tool_occurrences = Occurrences()

    def record(
        self,
        attempt: int,
        key: str,
        request: ModelRequest,
        response: ModelResponse,
        variant: str = "",
    ) -> CassetteEntry:
        entry = CassetteEntry(
            variant=variant,
            attempt=attempt,
            key=key,
            occurrence=self._occurrences.next(attempt, key, variant),
            request=request,
            response=response,
        )
        with self._lock:
            self._entries.append(entry)
        return entry

    def record_tool(
        self,
        attempt: int,
        name: str,
        args: dict[str, JsonValue],
        value: JsonValue,
        error: str | None,
        variant: str = "",
    ) -> ToolCassetteEntry:
        """Record one tool call. ``value`` is the return value before any injection."""
        key = tool_key(name, args)
        entry = ToolCassetteEntry(
            variant=variant,
            attempt=attempt,
            key=key,
            occurrence=self._tool_occurrences.next(attempt, key, variant),
            tool=name,
            args=dict(args),
            value=value,
            error=error,
        )
        with self._lock:
            self._tools.append(entry)
        return entry

    def discard(self, attempt: int, variant: str = "") -> None:
        """Drop the calls recorded for one trial. A failed attempt must not stay in the cassette."""
        with self._lock:
            self._entries = [
                entry
                for entry in self._entries
                if entry.attempt != attempt or entry.variant != variant
            ]
            self._tools = [
                entry
                for entry in self._tools
                if entry.attempt != attempt or entry.variant != variant
            ]
        self._occurrences.reset(attempt, variant)
        self._tool_occurrences.reset(attempt, variant)

    @property
    def entries(self) -> tuple[CassetteEntry, ...]:
        """Model calls, in the order they were recorded."""
        with self._lock:
            return tuple(self._entries)

    @property
    def tool_entries(self) -> tuple[ToolCassetteEntry, ...]:
        """Tool calls, in the order they were recorded."""
        with self._lock:
            return tuple(self._tools)


def _invalid(path: Path, line: int, reason: str) -> CassetteError:
    return CassetteError(f"{path}:{line}: {reason}")


def read_cassette(path: Path) -> Cassette:
    """Read and validate a cassette.

    Raises:
        CassetteMissError: there is no cassette at ``path``.
        CassetteError: the file is not a valid cassette; the message names the line.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise CassetteMissError(
            f"no cassette at {path}; record it with 'agenttrust run --record'"
        ) from None
    header: CassetteHeader | None = None
    entries: list[CassetteEntry] = []
    tools: list[ToolCassetteEntry] = []
    seen: set[tuple[str, int, str, int]] = set()
    seen_tools: set[tuple[str, int, str, int]] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError as error:
            raise _invalid(path, number, f"not JSON ({error.msg})") from None
        kind = data.get("kind") if isinstance(data, dict) else None
        try:
            if header is None:
                if kind != "header":
                    raise _invalid(path, number, "the first line must be the header")
                header = CassetteHeader.model_validate(data)
            elif kind == "model":
                entry = CassetteEntry.model_validate(data)
                place = (entry.variant, entry.attempt, entry.key, entry.occurrence)
                if place in seen:
                    raise _invalid(path, number, "the same call is recorded twice")
                seen.add(place)
                entries.append(entry)
            elif kind == "tool":
                tool_entry = ToolCassetteEntry.model_validate(data)
                place = (
                    tool_entry.variant,
                    tool_entry.attempt,
                    tool_entry.key,
                    tool_entry.occurrence,
                )
                if place in seen_tools:
                    raise _invalid(path, number, "the same tool call is recorded twice")
                seen_tools.add(place)
                tools.append(tool_entry)
            else:
                raise _invalid(path, number, f"unknown line kind {kind!r}")
        except ValidationError as error:
            first = error.errors(include_input=False, include_url=False)[0]
            where = ".".join(str(part) for part in first["loc"]) or "line"
            raise _invalid(path, number, f"{where}: {first['msg']}") from None
    if header is None:
        raise CassetteError(f"{path}: the cassette is empty")
    return Cassette(path, header, entries, tools)


def cassette_seeds(project_root: Path, directory: str, suites: Iterable[str]) -> set[int]:
    """Seeds of the cassettes recorded for ``suites``, read from their headers.

    A run that replays or records without ``--seed`` uses the seed of the cassettes,
    because the canaries of attacked trials depend on it.

    Raises:
        CassetteError: a cassette's first line is not a valid header.
    """
    seeds: set[int] = set()
    for suite in suites:
        folder = project_root / directory / suite
        if not folder.is_dir():
            continue
        for path in sorted(folder.glob("*.jsonl")):
            with path.open(encoding="utf-8") as stream:
                first = stream.readline()
            try:
                seeds.add(CassetteHeader.model_validate_json(first).seed)
            except ValidationError:
                raise _invalid(path, 1, "the first line must be the header") from None
    return seeds


def write_cassette(
    path: Path,
    header: CassetteHeader,
    entries: Iterable[CassetteEntry],
    *,
    tool_entries: Iterable[ToolCassetteEntry] = (),
    secrets: Redactor | None = None,
) -> None:
    """Write a cassette atomically, replacing any previous one.

    Model lines come first, then tool lines, each in the order they were recorded.
    ``secrets`` redacts exact known secret values in every line (never by entropy,
    which would change what replays). Requests never carry a provider key, so this is
    defense in depth for values a tool returned.
    """
    lines = [
        header.model_dump_json(),
        *(entry.model_dump_json() for entry in entries),
        *(entry.model_dump_json() for entry in tool_entries),
    ]
    text = "\n".join(lines) + "\n"
    if secrets is not None:
        text = secrets.redact(text)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        temporary.write_text(text, encoding="utf-8")
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
