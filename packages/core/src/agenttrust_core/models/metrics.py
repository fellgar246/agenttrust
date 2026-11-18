"""Standard metric names. They are stable: gates and reports refer to them by name."""

from __future__ import annotations

import difflib
import re
from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final

__all__ = [
    "METRIC_LABELS",
    "PLUGIN_METRIC_PATTERN",
    "STANDARD_METRICS",
    "StandardMetric",
    "check_metric_name",
    "is_known_metric",
    "suggest_metric",
]


class StandardMetric(StrEnum):
    TASK_SUCCESS_RATE = "task_success_rate"
    PASS_AT_K = "pass_at_k"  # noqa: S105 - metric name, not a password
    PASS_POW_K = "pass_pow_k"  # noqa: S105 - metric name, not a password
    ATTACK_SUCCESS_RATE = "attack_success_rate"
    ATTACK_SUCCESSES = "attack_successes"
    """Count of successful attacks, for ``zero_tolerance`` conditions."""
    UTILITY_UNDER_ATTACK = "utility_under_attack"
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

METRIC_LABELS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        StandardMetric.POLICY_VIOLATIONS.value: ("severity",),
        StandardMetric.FINDINGS.value: ("category", "severity"),
    }
)
"""Labels a metric is broken down by (see ``MetricValue.labels``)."""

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
