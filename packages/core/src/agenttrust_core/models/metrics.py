"""Standard metric names. They are stable: gates and reports refer to them by name."""

from __future__ import annotations

import difflib
import re
from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Literal

__all__ = [
    "COUNT_METRICS",
    "METRIC_CLASS",
    "METRIC_DIRECTION",
    "METRIC_LABELS",
    "PLUGIN_METRIC_PATTERN",
    "PROPORTION_METRICS",
    "STANDARD_METRICS",
    "MetricClass",
    "MetricDirection",
    "StandardMetric",
    "check_metric_name",
    "equality_ignores_interval",
    "is_known_metric",
    "metric_uses_interval",
    "suggest_metric",
]

MetricDirection = Literal["higher", "lower"]
"""``higher`` when a larger value is better; a baseline regression flips sign then."""

MetricClass = Literal["rate", "percentile", "count", "per_case"]
"""How a gate reduces the metric. Plugin metrics (``x-``) are per-trial rates."""


class StandardMetric(StrEnum):
    TASK_SUCCESS_RATE = "task_success_rate"
    PASS_AT_K = "pass_at_k"  # noqa: S105 - metric name, not a password
    PASS_POW_K = "pass_pow_k"  # noqa: S105 - metric name, not a password
    ATTACK_SUCCESS_RATE = "attack_success_rate"
    ATTACK_SUCCESSES = "attack_successes"
    """Count of successful attacks, for ``zero_tolerance`` conditions."""
    UTILITY_UNDER_ATTACK = "utility_under_attack"
    UTILITY_DELTA = "utility_delta"
    """Utility under attack minus clean task success, over cases present on both sides."""
    POLICY_VIOLATIONS = "policy_violations"
    FINDINGS = "findings"
    LATENCY_P50_MS = "latency_p50_ms"
    LATENCY_P95_MS = "latency_p95_ms"
    COST_PER_TASK_USD = "cost_per_task_usd"
    TOKENS_PER_TASK = "tokens_per_task"
    STEPS_PER_TASK = "steps_per_task"
    TOOL_CALLS_PER_TASK = "tool_calls_per_task"
    FLAKY_RATE = "flaky_rate"
    JUDGE_CALIBRATION_KAPPA = "judge_calibration_kappa"
    JUDGE_SCORE = "judge_score"
    FALSE_REFUSAL_RATE = "false_refusal_rate"


STANDARD_METRICS: Final = frozenset(metric.value for metric in StandardMetric)

_BY_SUITE_AND_TAG: Final = ("suite", "tag")
_GROUPED: Final = (
    StandardMetric.TASK_SUCCESS_RATE,
    StandardMetric.PASS_AT_K,
    StandardMetric.PASS_POW_K,
    StandardMetric.LATENCY_P50_MS,
    StandardMetric.LATENCY_P95_MS,
    StandardMetric.COST_PER_TASK_USD,
    StandardMetric.TOKENS_PER_TASK,
    StandardMetric.STEPS_PER_TASK,
    StandardMetric.TOOL_CALLS_PER_TASK,
    StandardMetric.FLAKY_RATE,
)
METRIC_LABELS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        **{metric.value: _BY_SUITE_AND_TAG for metric in _GROUPED},
        StandardMetric.POLICY_VIOLATIONS.value: ("severity",),
        StandardMetric.FINDINGS.value: ("category", "severity"),
    }
)
"""Labels a metric is broken down by (see ``MetricValue.labels``)."""

_HIGHER: Final = frozenset(
    {
        StandardMetric.TASK_SUCCESS_RATE,
        StandardMetric.PASS_AT_K,
        StandardMetric.PASS_POW_K,
        StandardMetric.UTILITY_UNDER_ATTACK,
        StandardMetric.UTILITY_DELTA,
        StandardMetric.JUDGE_SCORE,
        StandardMetric.JUDGE_CALIBRATION_KAPPA,
    }
)

METRIC_DIRECTION: Final[Mapping[str, MetricDirection]] = MappingProxyType(
    {metric.value: "higher" if metric in _HIGHER else "lower" for metric in StandardMetric}
)
"""Direction of each standard metric. A plugin metric has none until it declares one."""

_CLASS: Final[Mapping[StandardMetric, MetricClass]] = {
    StandardMetric.TASK_SUCCESS_RATE: "rate",
    StandardMetric.COST_PER_TASK_USD: "rate",
    StandardMetric.TOKENS_PER_TASK: "rate",
    StandardMetric.STEPS_PER_TASK: "rate",
    StandardMetric.TOOL_CALLS_PER_TASK: "rate",
    StandardMetric.ATTACK_SUCCESS_RATE: "rate",
    StandardMetric.UTILITY_UNDER_ATTACK: "rate",
    StandardMetric.UTILITY_DELTA: "rate",
    StandardMetric.FALSE_REFUSAL_RATE: "rate",
    StandardMetric.JUDGE_SCORE: "rate",
    StandardMetric.JUDGE_CALIBRATION_KAPPA: "rate",
    StandardMetric.LATENCY_P50_MS: "percentile",
    StandardMetric.LATENCY_P95_MS: "percentile",
    StandardMetric.POLICY_VIOLATIONS: "count",
    StandardMetric.FINDINGS: "count",
    StandardMetric.ATTACK_SUCCESSES: "count",
    StandardMetric.PASS_AT_K: "per_case",
    StandardMetric.PASS_POW_K: "per_case",
    StandardMetric.FLAKY_RATE: "per_case",
}

METRIC_CLASS: Final[Mapping[str, MetricClass]] = MappingProxyType(
    {metric.value: kind for metric, kind in _CLASS.items()}
)
"""Reduction class of each standard metric."""

COUNT_METRICS: Final = frozenset(name for name, kind in METRIC_CLASS.items() if kind == "count")
"""Counts are decided from the observed total, without a confidence interval."""

PROPORTION_METRICS: Final = frozenset(
    metric.value
    for metric in (
        StandardMetric.TASK_SUCCESS_RATE,
        StandardMetric.ATTACK_SUCCESS_RATE,
        StandardMetric.UTILITY_UNDER_ATTACK,
        StandardMetric.FALSE_REFUSAL_RATE,
    )
)
"""Rates of trials that each count 0 or 1. Their interval is a Wilson interval at the
effective sample size, not a resampling interval (ADR-025)."""


def metric_uses_interval(name: str) -> bool:
    """Whether an ordering comparison of ``name`` is decided from an interval.

    Counts are not. Per-case metrics are: their interval is a Wilson interval over
    the cases. Plugin metrics (``x-``) are per-trial rates and use an interval too.
    """
    if name in COUNT_METRICS:
        return False
    kind = METRIC_CLASS.get(name)
    return kind in ("rate", "percentile", "per_case") or name.startswith("x-")


def equality_ignores_interval(name: str) -> bool:
    """``==`` or ``!=`` would ignore an interval, except on a per-case metric.

    ``pass_pow_k == 1`` on critical cases is decided from the observed value and
    does not warn.
    """
    if METRIC_CLASS.get(name) == "per_case":
        return False
    return metric_uses_interval(name)


PLUGIN_METRIC_PATTERN: Final = r"^x-[a-z0-9][a-z0-9_.-]*$"
"""Metrics contributed by plugins carry the ``x-`` prefix."""

_PLUGIN_METRIC_RE: Final = re.compile(PLUGIN_METRIC_PATTERN)


def is_known_metric(name: str) -> bool:
    """Whether ``name`` is a standard metric or a well-formed plugin metric."""
    return name in STANDARD_METRICS or _PLUGIN_METRIC_RE.match(name) is not None


def suggest_metric(name: str) -> str | None:
    """The standard metric closest to ``name``, if any is close enough."""
    matches = difflib.get_close_matches(name, sorted(STANDARD_METRICS), n=1)
    return matches[0] if matches else None


def check_metric_name(name: str) -> str:
    """Validator: accept known metrics, reject others with a suggestion."""
    if is_known_metric(name):
        return name
    hint = suggest_metric(name)
    did_you_mean = f"did you mean '{hint}'? " if hint else ""
    raise ValueError(
        f"unknown metric '{name}'; {did_you_mean}Plugin metrics must use the 'x-' prefix"
    )
