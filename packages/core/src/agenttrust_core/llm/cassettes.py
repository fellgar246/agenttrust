"""Cassettes: the model calls of a case, recorded so a later run can replay them.

A cassette is ``<cassettes>/<suite>/<case>.jsonl`` inside the project, kept in version
control so CI replays without a key. The first line is a header with the model and the
seed of the recording; each other line is one model call::

    {"kind": "header", "format": 1, "provider": "openai", "model": "...", "seed": 7, ...}
    {"kind": "model", "attempt": 1, "key": "sha256:...", "occurrence": 0, "request": ..., ...}

A call is found by ``(variant, attempt, key, occurrence)``: ``variant`` is empty for a
clean trial and ``<campaign>/<attack>`` for an attacked one, ``key`` is ``request_key``
of the request, and ``occurrence`` counts identical requests within the same trial.
That tolerates concurrent calls arriving in another order and is strict about content.
Lines of kind ``tool`` are reserved for live tools and skipped by this version.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Annotated, Final, Literal

from pydantic import Field, StringConstraints, ValidationError

from agenttrust_core.errors import CassetteError, CassetteMissError
from agenttrust_core.models.base import ATModel, Sha256Digest, UtcDatetime
from agenttrust_core.models.llm import ModelRequest, ModelResponse
from agenttrust_core.redaction import Redactor

__all__ = [
    "CASSETTE_FORMAT",
    "Cassette",
    "CassetteEntry",
    "CassetteHeader",
    "CassetteRecorder",
    "Occurrences",
    "cassette_path",
    "cassette_seeds",
    "read_cassette",
    "write_cassette",
]

CASSETTE_FORMAT: Final = 1
_RESERVED_KINDS: Final = frozenset({"tool"})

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
    """Empty for a clean trial, ``<campaign>/<attack>`` for an attacked one."""
    attempt: Annotated[int, Field(ge=1)]
    key: Sha256Digest
    occurrence: Annotated[int, Field(ge=0)]
    request: ModelRequest
    response: ModelResponse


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

    def __init__(self, path: Path, header: CassetteHeader, entries: Sequence[CassetteEntry]):
        self.path = path
        self.header = header
        self.entries = tuple(entries)
        self._by_key = {
            (entry.variant, entry.attempt, entry.key, entry.occurrence): entry.response
            for entry in entries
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


class CassetteRecorder:
    """Collects the model calls of one case while a run records; thread-safe."""

    def __init__(self, header: CassetteHeader) -> None:
        self.header = header
        self._lock = threading.Lock()
        self._entries: list[CassetteEntry] = []
        self._occurrences = Occurrences()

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

    def discard(self, attempt: int, variant: str = "") -> None:
        """Drop the calls recorded for one trial. A failed attempt must not stay in the cassette."""
        with self._lock:
            self._entries = [
                entry
                for entry in self._entries
                if entry.attempt != attempt or entry.variant != variant
            ]
        self._occurrences.reset(attempt, variant)

    @property
    def entries(self) -> tuple[CassetteEntry, ...]:
        """In the order they were recorded."""
        with self._lock:
            return tuple(self._entries)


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
    seen: set[tuple[str, int, str, int]] = set()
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
            elif kind in _RESERVED_KINDS:
                continue
            elif kind == "model":
                entry = CassetteEntry.model_validate(data)
                place = (entry.variant, entry.attempt, entry.key, entry.occurrence)
                if place in seen:
                    raise _invalid(path, number, "the same call is recorded twice")
                seen.add(place)
                entries.append(entry)
            else:
                raise _invalid(path, number, f"unknown line kind {kind!r}")
        except ValidationError as error:
            first = error.errors(include_input=False, include_url=False)[0]
            where = ".".join(str(part) for part in first["loc"]) or "line"
            raise _invalid(path, number, f"{where}: {first['msg']}") from None
    if header is None:
        raise CassetteError(f"{path}: the cassette is empty")
    return Cassette(path, header, entries)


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
    secrets: Redactor | None = None,
) -> None:
    """Write a cassette atomically, replacing any previous one.

    ``secrets`` redacts exact known secret values (never by entropy, which would change
    what replays). Requests never carry a provider key, so this is defense in depth.
    """
    lines = [header.model_dump_json(), *(entry.model_dump_json() for entry in entries)]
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
