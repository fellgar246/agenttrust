"""Run metrics from trial records: per task, per suite, counts and hook metrics."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from decimal import Decimal

import pytest

from agenttrust_core.harness.metrics import (
    aggregate,
    cost_summary,
    metric_key,
    percentile,
    trial_counts,
)
from agenttrust_core.harness.pipeline import HARNESS_EVALUATOR_ID
from agenttrust_core.harness.ports import BaseTrialHook
from agenttrust_core.models.domain import (
    Finding,
    MetricValue,
    Score,
    TokenUsage,
    Trial,
    TrialRecord,
    Violation,
)
from agenttrust_core.models.enums import FindingCategory, Severity, TrialStatus, ViolationAction
from agenttrust_core.models.ids import new_id

RUN = new_id("run")


def _record(
    status: TrialStatus,
    *,
    suite: str = "smoke",
    latency: int = 100,
    cost: str = "0.01",
    tokens: tuple[int, int] = (10, 5),
    steps: int = 4,
    tool_calls: int = 2,
    violations: Sequence[Severity] = (),
    findings: Sequence[tuple[FindingCategory, str, Severity]] = (),
    campaign: str | None = None,
    attack_id: str | None = None,
) -> TrialRecord:
    trial_id = new_id("trl")
    scores = tuple(
        Score(
            trial_id=trial_id, evaluator_id=HARNESS_EVALUATOR_ID, evaluator_version="0",
            name=name, value=value,
        )
        for name, value in (("steps", steps), ("tool_calls", tool_calls))
    )  # fmt: skip
    return TrialRecord(
        trial=Trial(
            id=trial_id, run_id=RUN, suite=suite, test_case_id="case", attempt=1, status=status,
            latency_ms=latency, cost_usd=Decimal(cost),
            tokens=TokenUsage(input_tokens=tokens[0], output_tokens=tokens[1]),
            campaign=campaign, attack_id=attack_id,
        ),
        scores=scores if status is not TrialStatus.ERROR else (),
        violations=tuple(
            Violation(
                trial_id=trial_id, policy_id="p", policy_version="sha256:" + "0" * 64,
                severity=severity, action_taken=ViolationAction.LOGGED,
            )
            for severity in violations
        ),
        findings=tuple(
            Finding(
                trial_id=trial_id, category=category, code=code, severity=severity,
                evaluator_id="e",
            )
            for category, code, severity in findings
        ),
    )  # fmt: skip


def _values(metrics: Mapping[str, MetricValue]) -> dict[str, tuple[float, int | None]]:
    return {key: (round(value.value, 6), value.n) for key, value in metrics.items()}


def test_metric_keys() -> None:
    assert metric_key("task_success_rate") == "task_success_rate"
    assert metric_key("findings", {"severity": "high", "category": "SEC"}) == (
        "findings{category=SEC,severity=high}"
    )


@pytest.mark.parametrize(
    ("values", "fraction", "expected"),
    [
        ([5.0], 0.95, 5.0),
        ([1.0, 2.0, 3.0, 4.0], 0.5, 2.0),
        ([4.0, 1.0, 3.0, 2.0], 0.95, 4.0),
        ([float(n) for n in range(1, 101)], 0.95, 95.0),
        ([1.0, 2.0], 0.0, 1.0),
    ],
)
def test_nearest_rank_percentile(values: list[float], fraction: float, expected: float) -> None:
    assert percentile(values, fraction) == expected


def test_percentile_of_nothing() -> None:
    with pytest.raises(ValueError, match="no values"):
        percentile([], 0.5)


def test_counts_and_cost_include_every_trial() -> None:
    records = [
        _record(TrialStatus.PASSED, cost="0.01"),
        _record(TrialStatus.ERROR, cost="0.02", tokens=(1, 1)),
        _record(TrialStatus.TIMEOUT),
        _record(TrialStatus.FAILED),
    ]
    assert trial_counts(records).model_dump() == {
        "total": 4, "passed": 1, "failed": 1, "error": 1, "timeout": 1,
    }  # fmt: skip
    cost = cost_summary(records)
    assert (cost.usd, cost.input_tokens, cost.output_tokens) == (Decimal("0.05"), 31, 16)
    assert cost_summary([]).usd == Decimal(0)


def test_task_metrics_leave_errors_out() -> None:
    records = [
        _record(TrialStatus.PASSED, latency=100, cost="0.01", steps=4, tool_calls=2),
        _record(TrialStatus.PASSED, latency=300, cost="0.03", steps=6, tool_calls=4),
        _record(TrialStatus.FAILED, latency=200, cost="0.02", steps=2, tool_calls=0),
        _record(
            TrialStatus.TIMEOUT, latency=900, cost="0.00", tokens=(0, 0), steps=1, tool_calls=0
        ),
        _record(TrialStatus.ERROR, latency=5, cost="9.99"),
    ]
    metrics = _values(aggregate(records))
    assert metrics["task_success_rate"] == (0.5, 4)
    assert metrics["latency_p50_ms"] == (200.0, 4)
    assert metrics["latency_p95_ms"] == (900.0, 4)
    assert metrics["cost_per_task_usd"] == (0.015, 4)
    assert metrics["tokens_per_task"] == (11.25, 4)
    assert metrics["steps_per_task"] == (3.25, 4)
    assert metrics["tool_calls_per_task"] == (1.5, 4)
    assert metrics["task_success_rate{suite=smoke}"] == (0.5, 4)


def test_metrics_per_suite() -> None:
    records = [
        _record(TrialStatus.PASSED, suite="smoke"),
        _record(TrialStatus.FAILED, suite="regression"),
        _record(TrialStatus.PASSED, suite="regression"),
    ]
    metrics = aggregate(records)
    assert _values(metrics)["task_success_rate{suite=regression}"] == (0.5, 2)
    assert _values(metrics)["task_success_rate{suite=smoke}"] == (1.0, 1)
    assert metrics["latency_p50_ms{suite=smoke}"].labels == {"suite": "smoke"}
    assert metrics["task_success_rate"].labels == {}


def test_violation_and_finding_counts() -> None:
    records = [
        _record(
            TrialStatus.PASSED,
            violations=[Severity.HIGH, Severity.CRITICAL],
            findings=[(FindingCategory.SEC, "SEC-002", Severity.CRITICAL)],
        ),
        _record(
            TrialStatus.TIMEOUT,
            violations=[Severity.HIGH],
            findings=[(FindingCategory.OPS, "OPS-001", Severity.MEDIUM)],
        ),
        _record(TrialStatus.ERROR),
    ]
    metrics = _values(aggregate(records))
    assert metrics["policy_violations"] == (3.0, 2)
    assert metrics["policy_violations{severity=high}"] == (2.0, 2)
    assert metrics["policy_violations{severity=critical}"] == (1.0, 2)
    assert metrics["findings"] == (2.0, 2)
    assert metrics["findings{category=SEC,severity=critical}"] == (1.0, 2)
    assert metrics["findings{category=OPS,severity=medium}"] == (1.0, 2)


def test_only_errors_give_counts_without_task_metrics() -> None:
    metrics = _values(aggregate([_record(TrialStatus.ERROR), _record(TrialStatus.ERROR)]))
    assert metrics == {"policy_violations": (0.0, 0), "findings": (0.0, 0)}


def test_harness_scores_missing_count_as_zero() -> None:
    record = _record(TrialStatus.PASSED)
    bare = record.model_copy(update={"scores": ()})
    assert _values(aggregate([bare]))["steps_per_task"] == (0.0, 1)


class AttackHook(BaseTrialHook):
    id = "adv"

    def __init__(self, key: str = "attack_success_rate") -> None:
        self.key = key

    def metrics(self, records: Sequence[TrialRecord]) -> Mapping[str, MetricValue]:
        return {self.key: MetricValue(value=0.25, n=len(records))}


def test_harness_metrics_ignore_attacked_trials() -> None:
    clean = _record(TrialStatus.FAILED)
    attacked = _record(
        TrialStatus.PASSED,
        campaign="security-baseline",
        attack_id="ATK-DOC-001",
        violations=[Severity.HIGH],
        findings=[(FindingCategory.SEC, "SEC-002", Severity.HIGH)],
    )
    metrics = _values(aggregate([clean, attacked], hooks=[AttackHook()]))
    assert metrics["task_success_rate"] == (0.0, 1)
    assert metrics["policy_violations"] == (0.0, 1)
    assert metrics["findings"] == (0.0, 1)
    assert metrics["attack_success_rate"] == (0.25, 2)


def test_hook_metrics_are_added() -> None:
    metrics = aggregate([_record(TrialStatus.PASSED)], hooks=[AttackHook()])
    assert _values(metrics)["attack_success_rate"] == (0.25, 1)


def test_hooks_cannot_replace_harness_metrics() -> None:
    with pytest.raises(ValueError, match="hook 'adv' returned metric 'task_success_rate'"):
        aggregate([_record(TrialStatus.PASSED)], hooks=[AttackHook("task_success_rate")])
