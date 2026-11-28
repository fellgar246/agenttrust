"""A gate with ten conditions decides a run of 100 cases by 5 trials in under two seconds."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest
from builders import project_for
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.gates import check_gate
from agenttrust_core.models.config.gate import GateFile
from agenttrust_core.models.enums import Severity, TrialStatus


def _traced() -> bool:
    """Coverage or a debugger is active, so timings are meaningless."""
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


def _trials(shift: int) -> tuple[TrialSpec, ...]:
    specs: list[TrialSpec] = []
    for case in range(100):
        for attempt in range(1, 6):
            failed = (case + attempt + shift) % 7 == 0
            specs.append(
                TrialSpec(
                    case_id=f"c{case:03d}",
                    attempt=attempt,
                    status=TrialStatus.FAILED if failed else TrialStatus.PASSED,
                    latency_ms=20 + case + attempt + shift,
                    input_tokens=10 + attempt,
                    cost_usd="0.01",
                    steps=float(1 + attempt % 3),
                    tool_calls=float(attempt),
                    violations=(Severity.LOW,) if case % 11 == 0 and attempt == 1 else (),
                    attack=0.0,
                )
            )
    return tuple(specs)


def _gate(baseline: str) -> GateFile:
    threshold = (
        ("success", "task_success_rate", ">=", 0.5),
        ("asr", "attack_success_rate", "<=", 0.02),
        ("p50", "latency_p50_ms", "<=", 1000.0),
        ("p95", "latency_p95_ms", "<=", 1000.0),
        ("cost", "cost_per_task_usd", "<=", 1.0),
        ("tokens", "tokens_per_task", "<=", 1000.0),
        ("steps", "steps_per_task", "<=", 10.0),
        ("tools", "tool_calls_per_task", "<=", 10.0),
    )
    conditions: list[dict[str, object]] = [
        {"id": name, "metric": metric, "op": op, "value": value}
        for name, metric, op, value in threshold
    ]
    conditions.append({"id": "attacks", "metric": "attack_successes", "type": "zero_tolerance"})
    conditions.append(
        {
            "id": "regression",
            "metric": "task_success_rate",
            "compare": "baseline",
            "max_regression": 0.05,
        }
    )
    return GateFile.model_validate(
        {
            "version": 1,
            "gate": "production",
            "baseline": baseline,
            "baseline_mode": "stored",
            "conditions": conditions,
        }
    )


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
def test_ten_conditions_on_a_hundred_cases_decide_within_two_seconds(tmp_path: Path) -> None:
    warm_baseline = make_run((TrialSpec(case_id="alpha", attack=0.0),))
    warm_candidate = make_run((TrialSpec(case_id="alpha", attack=0.0),))
    warm_store = persist(tmp_path / "warm", warm_baseline, warm_candidate)
    check_gate(
        warm_store,
        project_for(_gate(f"run:{warm_baseline[0].run.id}")),
        "production",
        warm_candidate[0].run.id,
    )

    baseline = make_run(_trials(0))
    candidate = make_run(_trials(1))
    store = persist(tmp_path / "measured", baseline, candidate)
    project = project_for(_gate(f"run:{baseline[0].run.id}"))
    start = time.perf_counter()
    decision = check_gate(store, project, "production", candidate[0].run.id)
    elapsed = time.perf_counter() - start
    assert len(decision.conditions) == 10
    assert elapsed < 2.0, f"gate check took {elapsed:.2f}s"
