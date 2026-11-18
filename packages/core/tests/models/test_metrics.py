"""Standard metric names."""

from __future__ import annotations

import pytest

from agenttrust_core.models.metrics import (
    METRIC_LABELS,
    STANDARD_METRICS,
    StandardMetric,
    check_metric_name,
    is_known_metric,
    suggest_metric,
)


def test_standard_metrics_match_the_enum() -> None:
    assert {metric.value for metric in StandardMetric} == STANDARD_METRICS
    assert len(STANDARD_METRICS) == 18
    assert "attack_successes" in STANDARD_METRICS


def test_labelled_metrics_are_standard() -> None:
    assert set(METRIC_LABELS) <= STANDARD_METRICS
    assert METRIC_LABELS["findings"] == ("category", "severity")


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
