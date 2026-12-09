"""Attack success rate of two runs, side by side, read from what each run stored.

The two runs need not have tried the same attacks, so no paired test is run. Each
side keeps its own Wilson interval and the difference is descriptive.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from agenttrust_core.models.domain import AttackDiff, MetricValue, RunManifest
from agenttrust_core.models.metrics import StandardMetric

__all__ = ["ATTACK_DIMENSIONS", "attack_diffs"]

ATTACK_DIMENSIONS: Final = ("technique", "vector", "mutation")
"""Slices compared after the rate over every attack, in this order."""

_RATE: Final = StandardMetric.ATTACK_SUCCESS_RATE.value
_Slice = tuple[tuple[str, str], ...]


def attack_diffs(baseline: RunManifest, candidate: RunManifest) -> tuple[AttackDiff, ...]:
    """One difference for every attack, then one per technique, vector and mutation.

    A slice that only one run tried keeps that side and leaves the other empty.
    Empty when neither run tried an attack.
    """
    baseline_rates = _rates(baseline.run.metrics)
    candidate_rates = _rates(candidate.run.metrics)
    slices = sorted(set(baseline_rates) | set(candidate_rates), key=_order)
    return tuple(
        _diff(dict(key), baseline_rates.get(key), candidate_rates.get(key)) for key in slices
    )


def _rates(metrics: Mapping[str, MetricValue]) -> dict[_Slice, MetricValue]:
    found: dict[_Slice, MetricValue] = {}
    for key, value in metrics.items():
        name = key.split("{", 1)[0]
        labels = tuple(sorted(value.labels.items()))
        if name != _RATE or value.n == 0:
            continue
        if not labels or (len(labels) == 1 and labels[0][0] in ATTACK_DIMENSIONS):
            found[labels] = value
    return found


def _order(key: _Slice) -> tuple[int, str]:
    if not key:
        return (-1, "")
    dimension, value = key[0]
    return (ATTACK_DIMENSIONS.index(dimension), value)


def _diff(
    labels: dict[str, str], baseline: MetricValue | None, candidate: MetricValue | None
) -> AttackDiff:
    delta = None
    if baseline is not None and candidate is not None:
        delta = candidate.value - baseline.value
    return AttackDiff(labels=labels, baseline=baseline, candidate=candidate, delta=delta)
