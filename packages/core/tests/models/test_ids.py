"""Prefixed ULID identifiers."""

from __future__ import annotations

import threading
from typing import get_args

import pytest
from pydantic import TypeAdapter, ValidationError
from ulid import ULID

from agenttrust_core.models import (
    BenchmarkResultId,
    CalibrationId,
    ExperimentId,
    GateDecisionId,
    GateOverrideId,
    IdKind,
    JobId,
    RunId,
    TrialId,
    is_valid_id,
    new_id,
)
from agenttrust_core.models.ids import _MonotonicUlid

ID_TYPES = {
    "run": RunId,
    "trl": TrialId,
    "exp": ExperimentId,
    "gdc": GateDecisionId,
    "ovr": GateOverrideId,
    "cal": CalibrationId,
    "ben": BenchmarkResultId,
    "job": JobId,
}


@pytest.mark.parametrize("kind", get_args(IdKind))
def test_ids_prefix_and_ulid(kind: IdKind) -> None:
    value = new_id(kind)
    prefix, _, ulid = value.partition("_")
    assert prefix == kind
    assert len(ulid) == 26
    assert is_valid_id(value, kind)
    assert TypeAdapter(ID_TYPES[kind]).validate_python(value) == value


def test_ids_generated_in_sequence_sort_in_creation_order() -> None:
    ids = [new_id("run") for _ in range(2_000)]  # many share the same millisecond
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)


def test_monotonic_source_survives_clock_going_backwards() -> None:
    readings = iter([ULID.from_int(10_000), ULID.from_int(5)])  # second reading is "earlier"
    source = _MonotonicUlid(factory=lambda: next(readings))
    first = source.next()
    second = source.next()
    assert int(second) == int(first) + 1


def test_ids_are_unique_across_threads() -> None:
    results: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        batch = [new_id("trl") for _ in range(500)]
        with lock:
            results.extend(batch)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(set(results)) == 4_000


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("trl_01JD3Z6Q8K4N2XTCX61SEM5TAB", "run"),  # wrong prefix
        ("run_01JD3Z6Q8K4N2XTCX61SEM5TA", "run"),  # 25 chars
        ("run_01jd3z6q8k4n2xtcx61sem5tab", "run"),  # lowercase
        ("run_01JD3Z6Q8K4N2XTCX61SEM5TAI", "run"),  # I is not Crockford base32
        ("run_81JD3Z6Q8K4N2XTCX61SEM5TAB", "run"),  # overflows 128 bits
        ("run-01JD3Z6Q8K4N2XTCX61SEM5TAB", "run"),  # wrong separator
    ],
)
def test_malformed_ids_rejected(value: str, kind: IdKind) -> None:
    assert not is_valid_id(value, kind)
    with pytest.raises(ValidationError):
        TypeAdapter(ID_TYPES[kind]).validate_python(value)


def test_unknown_kind_rejected() -> None:
    with pytest.raises(ValueError, match="unknown id kind"):
        new_id("usr")  # type: ignore[arg-type]
