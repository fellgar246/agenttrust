"""Run metrics from trial records: per task, per suite, counts and hook metrics."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from decimal import Decimal

import pytest

from agenttrust_core.gates.interval import condition_interval
from agenttrust_core.gates.values import observe
from agenttrust_core.harness.metrics import (
    aggregate,
    cost_summary,
    metric_key,
    metric_seed,
    percentile,
    trial_counts,
)
from agenttrust_core.harness.pipeline import HARNESS_EVALUATOR_ID
from agenttrust_core.harness.ports import BaseTrialHook
from agenttrust_core.models.config.gate import ThresholdCondition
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
    case: str = "case",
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
            id=trial_id, run_id=RUN, suite=suite, test_case_id=case, attempt=1, status=status,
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


def test_only_errors_give_no_task_metrics() -> None:
    metrics = _values(aggregate([_record(TrialStatus.ERROR), _record(TrialStatus.ERROR)]))
    assert "task_success_rate" not in metrics  # a 0 with n = 0 would read as "nothing happened"
    # The case was attempted: pass^k is 0 because the error counts as not passed.
    assert metrics["pass_at_k"] == (0.0, 1)
    assert metrics["pass_pow_k"] == (0.0, 1)
    assert "flaky_rate" not in metrics


def test_harness_scores_missing_count_as_zero() -> None:
    record = _record(TrialStatus.PASSED)
    bare = record.model_copy(update={"scores": ()})
    assert _values(aggregate([bare]))["steps_per_task"] == (0.0, 1)


class AttackHook(BaseTrialHook):
    id = "adv"

    def __init__(self, key: str = "attack_success_rate") -> None:
        self.key = key

    def metrics(
        self, records: Sequence[TrialRecord], *, seed: int | None = None
    ) -> Mapping[str, MetricValue]:
        del seed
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


def test_a_case_with_two_tags_counts_in_both() -> None:
    records = [
        _record(
            TrialStatus.PASSED,
            case="a",
            findings=[(FindingCategory.OPS, "OPS-001", Severity.MEDIUM)],
        ),
        _record(TrialStatus.FAILED, case="b"),
        _record(TrialStatus.PASSED, case="c"),
    ]
    tags = {
        ("smoke", "a"): ("refunds", "billing"),
        ("smoke", "b"): ("refunds",),
        ("smoke", "c"): ("billing",),
    }
    first = aggregate(records, seed=4, tags=tags)
    again = aggregate(records, seed=4, tags=tags)
    refunds = first["task_success_rate{tag=refunds}"]
    billing = first["task_success_rate{tag=billing}"]
    assert (refunds.value, refunds.n) == (0.5, 2)  # a passed, b failed
    assert (billing.value, billing.n) == (1.0, 2)  # a and c passed
    assert refunds.ci_low is not None
    assert refunds.ci_high is not None
    assert refunds.ci_low <= refunds.value <= refunds.ci_high
    repeated = again["task_success_rate{tag=refunds}"]
    assert (refunds.ci_low, refunds.ci_high) == (repeated.ci_low, repeated.ci_high)
    assert first["pass_pow_k{tag=refunds}"].value == 0.5
    assert first["pass_pow_k{tag=billing}"].value == 1.0
    assert first["findings{category=OPS,severity=medium}"].value == 1.0
    assert not any("tag=" in key and key.startswith("findings") for key in first)
    solo = aggregate(records[:1], seed=4, tags={("smoke", "a"): ("refunds", "billing")})
    assert solo["task_success_rate{tag=refunds}"].ci_low is None
    assert solo["task_success_rate{tag=billing}"].value == 1.0
    assert solo["pass_at_k{tag=refunds}"].ci_low is not None


def test_an_empty_or_repeated_tag_counts_once() -> None:
    records = [_record(TrialStatus.PASSED, case="a"), _record(TrialStatus.FAILED, case="b")]
    tags = {("smoke", "a"): ("", "refunds", "refunds"), ("smoke", "b"): ("refunds",)}
    metrics = aggregate(records, tags=tags)
    assert metrics["task_success_rate{tag=refunds}"].n == 2
    assert not any("{tag=}" in name for name in metrics)


def test_hooks_cannot_replace_harness_metrics() -> None:
    with pytest.raises(ValueError, match="hook 'adv' returned metric 'task_success_rate'"):
        aggregate([_record(TrialStatus.PASSED)], hooks=[AttackHook("task_success_rate")])


_TASKS = (
    "task_success_rate",
    "latency_p50_ms",
    "latency_p95_ms",
    "cost_per_task_usd",
    "tokens_per_task",
    "steps_per_task",
    "tool_calls_per_task",
)


def _condition(metric: str) -> ThresholdCondition:
    return ThresholdCondition.model_validate({"id": "c", "metric": metric, "op": ">=", "value": 0})


def _varied() -> list[TrialRecord]:
    return [
        _record(TrialStatus.PASSED, case="a", suite="smoke", latency=100),
        _record(TrialStatus.PASSED, case="a", suite="smoke", latency=400),
        _record(TrialStatus.FAILED, case="b", suite="smoke", latency=200),
        _record(TrialStatus.PASSED, case="b", suite="smoke", latency=800),
        _record(TrialStatus.PASSED, case="c", suite="regression", latency=150),
        _record(TrialStatus.ERROR, case="d", suite="smoke", latency=5),
    ]


def test_task_intervals_contain_the_value_and_repeat() -> None:
    records = _varied()
    first = aggregate(records, seed=11)
    second = aggregate(records, seed=11)
    for name in _TASKS:
        metric = first[name]
        assert metric.ci_low is not None
        assert metric.ci_high is not None
        assert metric.ci_low <= metric.value <= metric.ci_high
        assert (metric.ci_low, metric.ci_high) == (second[name].ci_low, second[name].ci_high)
        suite = first[f"{name}{{suite=smoke}}"]
        assert suite.ci_low is not None
        assert suite.ci_high is not None
        assert suite.ci_low <= suite.value <= suite.ci_high
    # One counted case in the suite: the bootstrap is undefined, as in the gate.
    assert first["task_success_rate{suite=regression}"].ci_low is None
    assert first["findings"].ci_low is None
    assert aggregate(records)["task_success_rate"].ci_low is None


def test_task_success_interval_matches_the_gate() -> None:
    records = _varied()
    seed = 11
    metrics = aggregate(records, seed=seed)
    observed = observe(records, _condition("task_success_rate"), {})
    assert observed is not None
    interval, note = condition_interval(
        observed,
        _condition("task_success_rate"),
        confidence=0.95,
        resamples=2000,
        seed=metric_seed(seed, "task_success_rate"),
    )
    assert note is None
    rate = metrics["task_success_rate"]
    assert (rate.ci_low, rate.ci_high) == interval


@pytest.mark.parametrize("seed", [-1, True, "1"])
def test_a_metric_seed_needs_a_non_negative_int(seed: object) -> None:
    with pytest.raises(ValueError, match="non-negative int"):
        metric_seed(seed, "task_success_rate")  # type: ignore[arg-type]


def test_one_case_has_no_task_interval() -> None:
    metrics = aggregate(
        [_record(TrialStatus.PASSED, case="only"), _record(TrialStatus.FAILED, case="only")],
        seed=3,
    )
    assert metrics["task_success_rate"].ci_low is None
    assert metrics["pass_pow_k"].value == 0.0
    assert metrics["pass_at_k"].value == 1.0
    assert metrics["pass_pow_k"].ci_low is not None  # Wilson still exists for one case
    assert metrics["flaky_rate"].value == 1.0
    assert metrics["flaky_rate"].n == 1


def test_pass_metrics_use_wilson_over_cases_and_match_the_gate() -> None:
    records = _varied()
    metrics = aggregate(records, seed=11)
    observed = observe(records, _condition("pass_pow_k"), {})
    assert observed is not None
    power = metrics["pass_pow_k"]
    assert power.value == observed.value
    assert power.n == 4  # a, b, c and the error-only case
    assert power.ci_low is not None
    assert power.ci_high is not None
    assert power.ci_low <= power.value <= power.ci_high
    at = metrics["pass_at_k"]
    assert at.value == 0.75  # the error-only case is the one with no pass
    assert at.ci_low is not None
    assert at.ci_high is not None
    assert at.ci_low <= at.value <= at.ci_high
    flaky = metrics["flaky_rate"]
    assert flaky.n == 2  # a passed twice; b passed and failed
    assert flaky.value == 0.5
    assert flaky.ci_low is not None
    assert flaky.ci_high is not None
    assert flaky.ci_low <= flaky.value <= flaky.ci_high
    suite = metrics["pass_pow_k{suite=smoke}"]
    assert suite.n == 3
    assert suite.ci_low is not None


@pytest.mark.perf
def test_aggregate_500_trials_under_one_second() -> None:
    records = [
        _record(
            TrialStatus.PASSED if index % 3 else TrialStatus.FAILED,
            case=f"c{index}",
            suite="smoke" if index % 2 else "regression",
        )
        for index in range(500)
    ]
    started = time.perf_counter()
    metrics = aggregate(records, seed=1)
    assert time.perf_counter() - started < 1.0
    assert metrics["task_success_rate"].ci_low is not None
    assert metrics["pass_pow_k"].n == 500


def test_task_success_interval_is_a_bounded_wilson_interval_whatever_the_seed() -> None:
    records = [
        _record(TrialStatus.FAILED if case == "fails" else TrialStatus.PASSED, case=case)
        for case in ("fails", "b", "c", "d")
        for _ in range(3)
    ]
    first = aggregate(records, seed=1)["task_success_rate"]
    second = aggregate(records, seed=2)["task_success_rate"]
    assert first.value == pytest.approx(0.75)
    assert first.ci_low == pytest.approx(0.3006, abs=1e-4)
    assert first.ci_high == pytest.approx(0.9544, abs=1e-4)
    assert (first.ci_low, first.ci_high) == (second.ci_low, second.ci_high)
    perfect = aggregate([_record(TrialStatus.PASSED, case=c) for c in "abcd"], seed=1)
    success = perfect["task_success_rate"]
    assert success.ci_high == 1
    assert success.ci_low is not None
    assert 0 < success.ci_low < 1
