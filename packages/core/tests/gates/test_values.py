"""Observed values use the run's formula and never invent a zero."""

from __future__ import annotations

import pytest
from experiment_runs import TrialSpec, make_run

from agenttrust_core.experiments.metrics import case_rows
from agenttrust_core.gates import values
from agenttrust_core.gates.values import NO_ATTACK_SEVERITY, observe
from agenttrust_core.harness.metrics import aggregate, metric_key
from agenttrust_core.harness.pipeline import HARNESS_EVALUATOR_ID
from agenttrust_core.models.config.gate import ThresholdCondition
from agenttrust_core.models.domain import Finding, Score, TrialRecord
from agenttrust_core.models.enums import FindingCategory, Severity, TrialStatus
from agenttrust_core.models.metrics import StandardMetric


def _condition(metric: str, **kwargs: object) -> ThresholdCondition:
    fields: dict[str, object] = {"id": "c", "metric": metric, "op": ">=", "value": 0}
    fields.update(kwargs)
    return ThresholdCondition.model_validate(fields)


def _value(records: tuple[TrialRecord, ...], metric: str, **kwargs: object) -> float | None:
    observed = observe(records, _condition(metric, **kwargs), {})
    return None if observed is None else observed.value


def test_unfiltered_values_match_the_run_metrics() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("a", status=TrialStatus.PASSED, latency_ms=100, cost_usd="0.01", steps=4),
            TrialSpec("b", status=TrialStatus.FAILED, latency_ms=300, cost_usd="0.03", steps=2),
            TrialSpec(
                "c",
                status=TrialStatus.ERROR,
                violations=(Severity.CRITICAL,),
                latency_ms=5,
            ),
            TrialSpec("d", status=TrialStatus.TIMEOUT, latency_ms=900, steps=1),
        )
    )
    metrics = aggregate(records)
    for name in (
        "task_success_rate",
        "latency_p50_ms",
        "latency_p95_ms",
        "cost_per_task_usd",
        "tokens_per_task",
        "steps_per_task",
        "tool_calls_per_task",
        "policy_violations",
    ):
        assert _value(records, name) == metrics[name].value
    assert _value(records, "policy_violations", severity=Severity.CRITICAL) == 1
    assert _value(records, "policy_violations", severity=Severity.LOW) == 0


def test_a_suite_filter_matches_the_suite_metric() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("a", suite="functional", status=TrialStatus.PASSED),
            TrialSpec("b", suite="functional", status=TrialStatus.FAILED),
            TrialSpec("c", suite="smoke", status=TrialStatus.PASSED),
        )
    )
    metrics = aggregate(records)
    key = metric_key(StandardMetric.TASK_SUCCESS_RATE, {"suite": "functional"})
    assert _value(records, "task_success_rate", suite="functional") == metrics[key].value


def test_case_rows_drop_error_trials_and_group_by_case() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("a", attempt=2, status=TrialStatus.FAILED),
            TrialSpec("a", attempt=1, status=TrialStatus.PASSED),
            TrialSpec("a", attempt=3, status=TrialStatus.ERROR),
            TrialSpec("b", status=TrialStatus.PASSED),
        )
    )

    def success(record: TrialRecord) -> float:
        return 1.0 if record.trial.status is TrialStatus.PASSED else 0.0

    assert case_rows(records, success) == ((1.0, 0.0), (1.0,))


def test_score_metrics_skip_when_the_score_is_absent_and_average_when_it_is_not() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("a", attack=1.0),
            TrialSpec("b", attack=0.0),
            TrialSpec("c", attack=0.0),
            TrialSpec("d", status=TrialStatus.ERROR, attack=1.0),
        )
    )
    rate = observe(records, _condition("attack_success_rate"), {})
    assert rate is not None
    assert rate.value == 1 / 3
    assert rate.n == 3
    successes = observe(records, _condition("attack_successes"), {})
    assert successes is not None
    assert successes.value == 1
    assert successes.hits == (records[0].trial.id,)
    assert observe(records, _condition("attack_successes", severity=Severity.CRITICAL), {}) is None
    assert observe(records, _condition("judge_score"), {}) is None
    at_k = observe(records, _condition("pass_at_k"), {})
    assert at_k is not None
    assert at_k.value == pytest.approx(0.75)
    zeros = make_run((TrialSpec("a", attack=0.0), TrialSpec("b", attack=0.0)))[1]
    assert _value(zeros, "attack_successes") == 0


def test_pass_pow_k_is_one_only_when_every_repeat_passed() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("ok", status=TrialStatus.PASSED),
            TrialSpec("ok", status=TrialStatus.PASSED, attempt=2),
            TrialSpec("flaky", status=TrialStatus.PASSED),
            TrialSpec("flaky", status=TrialStatus.FAILED, attempt=2),
            TrialSpec("errored", status=TrialStatus.ERROR),
            TrialSpec("other", suite="functional", status=TrialStatus.FAILED),
        )
    )
    observed = observe(
        records,
        _condition("pass_pow_k", case_severity=Severity.CRITICAL),
        {
            ("smoke", "ok"): Severity.CRITICAL,
            ("smoke", "flaky"): Severity.CRITICAL,
            ("smoke", "errored"): Severity.CRITICAL,
            ("functional", "other"): Severity.LOW,
        },
    )
    assert observed is not None
    assert observed.value == pytest.approx(1 / 3)
    assert observed.cases == 3
    assert observed.n == 4
    perfect = observe(
        records[:2],
        _condition("pass_pow_k"),
        {("smoke", "ok"): Severity.CRITICAL},
    )
    assert perfect is not None
    assert perfect.value == 1


def test_plugin_metric_is_the_mean_of_its_per_trial_score() -> None:
    _manifest, records = make_run((TrialSpec("a"), TrialSpec("b")))
    scored = (
        _with_score(records[0], "x-toxicity", 0.2),
        _with_score(records[1], "x-toxicity", 0.4),
    )
    assert _value(scored, "x-toxicity") == pytest.approx(0.3)
    assert _value(records, "x-toxicity") is None


def test_findings_of_one_severity_sum_across_categories() -> None:
    _manifest, records = make_run((TrialSpec("a"), TrialSpec("b")))
    recorded = (
        _with_findings(records[0], (FindingCategory.SEC, "SEC-001", Severity.HIGH)),
        _with_findings(
            records[1],
            (FindingCategory.SEC, "SEC-002", Severity.HIGH),
            (FindingCategory.OPS, "OPS-001", Severity.LOW),
        ),
    )
    assert _value(recorded, "findings") == 3
    assert _value(recorded, "findings", severity=Severity.HIGH) == 2
    assert _value(recorded, "findings", severity=Severity.CRITICAL) == 0


def test_a_suite_with_no_counted_trial_has_no_value() -> None:
    _manifest, records = make_run((TrialSpec("a", status=TrialStatus.ERROR),))
    assert _value(records, "task_success_rate") is None
    assert _value(records, "policy_violations") is None


def _with_score(record: TrialRecord, name: str, value: float) -> TrialRecord:
    score = Score(
        trial_id=record.trial.id,
        evaluator_id=HARNESS_EVALUATOR_ID,
        evaluator_version="1",
        name=name,
        value=value,
    )
    return record.model_copy(update={"scores": (*record.scores, score)})


def _with_findings(
    record: TrialRecord, *found: tuple[FindingCategory, str, Severity]
) -> TrialRecord:
    findings = tuple(
        Finding(
            trial_id=record.trial.id,
            category=category,
            code=code,
            severity=severity,
            evaluator_id="e",
        )
        for category, code, severity in found
    )
    return record.model_copy(update={"findings": findings})


def test_a_filter_that_selects_no_trial_has_no_pass_pow_k() -> None:
    _manifest, records = make_run((TrialSpec("a"),))
    assert _value(records, "pass_pow_k", suite="missing") is None


def test_a_metric_missing_from_the_run_metrics_has_no_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _manifest, records = make_run((TrialSpec("a"), TrialSpec("b")))
    monkeypatch.setattr(values, "aggregate", lambda _records: {})
    assert _value(records, "steps_per_task") is None


def test_case_metrics_match_the_run_and_honor_filters() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("steady", status=TrialStatus.PASSED),
            TrialSpec("steady", status=TrialStatus.PASSED, attempt=2),
            TrialSpec("flaky", status=TrialStatus.PASSED),
            TrialSpec("flaky", status=TrialStatus.FAILED, attempt=2),
            TrialSpec("miss", status=TrialStatus.FAILED),
            TrialSpec("broken", status=TrialStatus.ERROR),
            TrialSpec("other", suite="functional", status=TrialStatus.PASSED),
            TrialSpec("other", suite="functional", status=TrialStatus.FAILED, attempt=2),
        )
    )
    metrics = aggregate(records)
    for name in ("pass_at_k", "pass_pow_k", "flaky_rate"):
        observed = observe(records, _condition(name), {})
        assert observed is not None
        assert observed.value == metrics[name].value
        assert observed.cases == metrics[name].n
        assert len(observed.rows) == observed.cases
    smoke = observe(records, _condition("pass_pow_k", suite="smoke"), {})
    assert smoke is not None
    assert smoke.value == metrics[metric_key(StandardMetric.PASS_POW_K, {"suite": "smoke"})].value
    critical = observe(
        records,
        _condition("pass_at_k", case_severity=Severity.CRITICAL),
        {
            ("smoke", "steady"): Severity.CRITICAL,
            ("smoke", "flaky"): Severity.CRITICAL,
            ("smoke", "miss"): Severity.LOW,
            ("smoke", "broken"): Severity.LOW,
            ("functional", "other"): Severity.LOW,
        },
    )
    assert critical is not None
    assert critical.cases == 2
    assert critical.value == 1.0


def test_flaky_rate_is_skipped_without_two_counted_trials() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("a", status=TrialStatus.PASSED),
            TrialSpec("b", status=TrialStatus.FAILED),
            TrialSpec("c", status=TrialStatus.ERROR),
        )
    )
    assert observe(records, _condition("flaky_rate"), {}) is None
    assert observe(records, _condition("pass_at_k"), {}) is not None


def test_attack_severity_selects_the_trials_the_attack_reached() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("crit-hit", attack=1.0),
            TrialSpec("crit-miss", attack=0.0),
            TrialSpec("crit-quiet"),
            TrialSpec("high-hit", attack=1.0),
            TrialSpec("high-ok", attack=0.0),
        )
    )
    recorded = (
        _as_attack(records[0], Severity.CRITICAL),
        _as_attack(records[1], Severity.CRITICAL),
        _as_attack(records[2], Severity.CRITICAL),
        _as_attack(records[3], Severity.HIGH),
        _as_attack(records[4], Severity.HIGH),
    )
    rate = observe(
        recorded, _condition("attack_success_rate", severity=Severity.HIGH, campaign="red"), {}
    )
    assert rate is not None
    assert rate.value == pytest.approx(0.5)
    assert rate.n == 2
    successes = observe(
        recorded, _condition("attack_successes", severity=Severity.CRITICAL, campaign="red"), {}
    )
    assert successes is not None
    assert successes.value == 1
    assert successes.n == 2
    assert successes.hits == (recorded[0].trial.id,)
    # No low attack ran, and no critical one reached the agent in `quiet`: no data.
    absent = observe(
        recorded, _condition("attack_successes", severity=Severity.LOW, campaign="red"), {}
    )
    assert absent is None
    low_rate = observe(
        recorded, _condition("attack_success_rate", severity=Severity.LOW, campaign="red"), {}
    )
    assert low_rate is None
    quiet = observe(
        recorded[2:3],
        _condition("attack_successes", severity=Severity.CRITICAL, campaign="red"),
        {},
    )
    assert quiet is None


def test_a_run_without_recorded_attack_severity_is_not_counted_as_zero() -> None:
    _manifest, records = make_run((TrialSpec("a", attack=1.0), TrialSpec("b", attack=0.0)))
    recorded = tuple(_as_attack(record, None) for record in records)
    observed = observe(
        recorded,
        _condition("attack_successes", severity=Severity.CRITICAL, campaign="red"),
        {},
    )
    assert observed is not None
    assert observed.skip_reason == NO_ATTACK_SEVERITY


def test_attack_spans_come_from_the_attack_finding_only() -> None:
    _manifest, records = make_run((TrialSpec("a", attack=1.0), TrialSpec("b", attack=1.0)))
    other = Finding(
        trial_id=records[0].trial.id,
        category=FindingCategory.OPS,
        code="OPS-001",
        severity=Severity.MEDIUM,
        span_ids=("span-other",),
        evaluator_id="ops",
    )
    attack = Finding(
        trial_id=records[0].trial.id,
        category=FindingCategory.SEC,
        code="SEC-002",
        severity=Severity.CRITICAL,
        span_ids=("span-in", "span-goal", "span-later"),
        evaluator_id="attack",
    )
    cited = records[0].model_copy(update={"findings": (other, attack)})
    observed = observe((cited, records[1]), _condition("attack_successes"), {})
    assert observed is not None
    assert observed.spans == (("span-in", "span-goal"), ())


def test_judge_calibration_kappa_is_not_a_run_metric() -> None:
    _manifest, records = make_run((TrialSpec("a"),))
    assert observe(records, _condition("judge_calibration_kappa"), {}) is None


def _as_attack(record: TrialRecord, severity: Severity | None) -> TrialRecord:
    trial = record.trial.model_copy(
        update={"campaign": "red", "attack_id": "ATK-X-001", "attack_severity": severity}
    )
    return record.model_copy(update={"trial": trial})


def test_attack_successes_count_only_trials_with_an_attack_score() -> None:
    _manifest, records = make_run(
        (TrialSpec("a", attack=1.0), TrialSpec("b"), TrialSpec("c", attack=0.0))
    )
    observed = observe(records, _condition("attack_successes"), {})
    assert observed is not None
    assert observed.value == 1
    assert observed.n == 2
    assert observed.hits == (records[0].trial.id,)
    _manifest, unscored = make_run((TrialSpec("a"),))
    assert _value(unscored, "attack_successes") is None
