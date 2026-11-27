"""A comparison of 100 cases by 5 trials stays under two seconds."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.experiments import compare_runs
from agenttrust_core.models.enums import Severity, TrialStatus


def _traced() -> bool:
    """Coverage or a debugger is active, so timings are meaningless."""
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


def _trials(shift: int) -> tuple[TrialSpec, ...]:
    specs: list[TrialSpec] = []
    for case in range(100):
        for attempt in range(1, 6):
            failed = (case + attempt + shift) % 5 == 0
            specs.append(
                TrialSpec(
                    case_id=f"c{case:03d}",
                    attempt=attempt,
                    status=TrialStatus.FAILED if failed else TrialStatus.PASSED,
                    latency_ms=20 + case + attempt + shift * 10,
                    input_tokens=10 + attempt,
                    cost_usd="0.01",
                    steps=float(1 + attempt % 3),
                    tool_calls=float(attempt),
                    violations=(Severity.LOW,) if case % 11 == 0 and attempt == 1 else (),
                )
            )
    return tuple(specs)


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
def test_hundred_cases_compare_within_two_seconds(tmp_path: Path) -> None:
    warmup = (
        make_run((TrialSpec(case_id="alpha"),)),
        make_run((TrialSpec(case_id="alpha", status=TrialStatus.FAILED),)),
    )
    warm_store = persist(tmp_path / "warm", *warmup)
    compare_runs(warm_store, warmup[0][0].run.id, [warmup[1][0].run.id])

    baseline = make_run(_trials(0))
    candidate = make_run(_trials(1))
    store = persist(tmp_path / "measured", baseline, candidate)
    start = time.perf_counter()
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    elapsed = time.perf_counter() - start
    assert experiment.comparisons[0].metrics
    assert elapsed < 2.0, f"comparison took {elapsed:.2f}s"
