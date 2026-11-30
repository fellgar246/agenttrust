"""Prefixed ULID identifiers for persisted entities (``run_01J…``)."""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from typing import Annotated, Final, Literal, get_args

from pydantic import StringConstraints
from ulid import ULID

__all__ = [
    "ID_PATTERNS",
    "BenchmarkResultId",
    "CalibrationId",
    "ExperimentId",
    "GateDecisionId",
    "GateOverrideId",
    "IdKind",
    "JobId",
    "RunId",
    "TrialId",
    "is_valid_id",
    "new_id",
]

IdKind = Literal["run", "trl", "exp", "gdc", "ovr", "cal", "ben", "job"]
"""Prefixes: ``run`` (Run), ``trl`` (Trial), ``exp`` (Experiment), ``gdc`` (GateDecision),
``ovr`` (GateOverride), ``cal`` (JudgeCalibration), ``ben`` (BenchmarkResult) and ``job``
(a job in a ``JobQueue``)."""

# Crockford base32 without I, L, O and U. A 128-bit ULID starts with 0-7.
_ULID_PATTERN: Final = r"[0-7][0-9A-HJKMNP-TV-Z]{25}"

ID_PATTERNS: Final[dict[str, str]] = {
    kind: rf"^{kind}_{_ULID_PATTERN}$" for kind in get_args(IdKind)
}

RunId = Annotated[str, StringConstraints(pattern=ID_PATTERNS["run"])]
TrialId = Annotated[str, StringConstraints(pattern=ID_PATTERNS["trl"])]
ExperimentId = Annotated[str, StringConstraints(pattern=ID_PATTERNS["exp"])]
GateDecisionId = Annotated[str, StringConstraints(pattern=ID_PATTERNS["gdc"])]
GateOverrideId = Annotated[str, StringConstraints(pattern=ID_PATTERNS["ovr"])]
CalibrationId = Annotated[str, StringConstraints(pattern=ID_PATTERNS["cal"])]
BenchmarkResultId = Annotated[str, StringConstraints(pattern=ID_PATTERNS["ben"])]
JobId = Annotated[str, StringConstraints(pattern=ID_PATTERNS["job"])]

_COMPILED: Final = {kind: re.compile(pattern) for kind, pattern in ID_PATTERNS.items()}


class _MonotonicUlid:
    """ULID source whose values strictly increase within the process.

    Plain ULIDs created in the same millisecond have random low bits, so they may sort
    out of creation order. If a new value is not greater than the previous one (same
    millisecond, or the clock moved backwards), the previous value plus one is used.
    """

    def __init__(self, factory: Callable[[], ULID] = ULID) -> None:
        self._factory = factory
        self._lock = threading.Lock()
        self._last = 0

    def next(self) -> ULID:
        with self._lock:
            candidate = int(self._factory())
            if candidate <= self._last:
                candidate = self._last + 1
            self._last = candidate
            return ULID.from_int(candidate)


_source = _MonotonicUlid()


def new_id(kind: IdKind) -> str:
    """Return a new identifier such as ``run_01JD3…`` (prefix + 26-char ULID).

    Identifiers generated in sequence within a process sort in creation order.
    """
    if kind not in ID_PATTERNS:
        raise ValueError(f"unknown id kind: {kind!r}")
    return f"{kind}_{_source.next()}"


def is_valid_id(value: str, kind: IdKind) -> bool:
    """Return whether ``value`` is a well-formed identifier of the given kind."""
    return _COMPILED[kind].fullmatch(value) is not None
