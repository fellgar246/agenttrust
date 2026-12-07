"""Standard metric names."""

from __future__ import annotations

import pytest

from agenttrust_core.models.metrics import (
    METRIC_CLASS,
    METRIC_DIRECTION,
    METRIC_LABELS,
    STANDARD_METRICS,
    StandardMetric,
    check_metric_name,
    is_known_metric,
    suggest_metric,
)


def test_standard_metrics_match_the_enum() -> None:
    assert {metric.value for metric in StandardMetric} == STANDARD_METRICS
    assert len(STANDARD_METRICS) == 19
    assert "attack_successes" in STANDARD_METRICS


def test_every_standard_metric_has_a_direction_and_a_class() -> None:
    assert set(METRIC_DIRECTION) == STANDARD_METRICS
    assert set(METRIC_CLASS) == STANDARD_METRICS
    assert METRIC_DIRECTION["task_success_rate"] == "higher"
    assert METRIC_DIRECTION["judge_score"] == "higher"
    assert METRIC_DIRECTION["attack_success_rate"] == "lower"
    assert METRIC_DIRECTION["policy_violations"] == "lower"
    assert METRIC_DIRECTION["false_refusal_rate"] == "lower"
    assert METRIC_CLASS["latency_p95_ms"] == "percentile"
    assert METRIC_CLASS["attack_successes"] == "count"
    assert METRIC_CLASS["pass_pow_k"] == "per_case"  # noqa: S105 - metric name, not a password
    assert "x-toxicity" not in METRIC_DIRECTION


def test_labelled_metrics_are_standard() -> None:
    assert set(METRIC_LABELS) <= STANDARD_METRICS
    assert METRIC_LABELS["findings"] == ("category", "severity")
    assert METRIC_LABELS["policy_violations"] == ("severity",)
    assert METRIC_LABELS["task_success_rate"] == ("suite", "tag")
    assert METRIC_LABELS["pass_pow_k"] == ("suite", "tag")


@pytest.mark.parametrize("name", ["task_success_rate", "judge_score", "x-toxicity", "x-a.b_c-d"])
def test_known_metrics(name: str) -> None:
    assert is_known_metric(name)
    assert check_metric_name(name) == name


@pytest.mark.parametrize(
    "name", ["x-", "x-Toxicity", "X-toxicity", "custom", "policy_violations{severity}"]
)
def test_unknown_metrics(name: str) -> None:
    assert not is_known_metric(name)
    with pytest.raises(ValueError, match="unknown metric"):
        check_metric_name(name)


def test_suggestion_for_a_typo() -> None:
    assert suggest_metric("latency_p59_ms") in {"latency_p95_ms", "latency_p50_ms"}
    assert suggest_metric("qwerty") is None
