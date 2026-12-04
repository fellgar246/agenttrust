"""Interval for a proportion of trials that are grouped by case.

Each trial is 0 or 1, and the trials of a case are correlated. The interval is the
Wilson score interval at the effective sample size: the trials discounted by the
design effect ``1 + (mean_trials - 1) * ICC`` (see :func:`effective_sample_size`).
It always lies in [0, 1], and it keeps a width when every case has the same rate,
where a resampling interval would collapse to a point.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

from agenttrust_core.stats.clusters import effective_sample_size
from agenttrust_core.stats.intervals import wilson_bounds
from agenttrust_core.stats.resampling import Interval

__all__ = ["binary_rows", "clustered_proportion_interval"]


def binary_rows(rows: Sequence[Sequence[float]]) -> bool:
    """Whether there is at least one trial and every trial value is exactly 0 or 1."""
    values = [value for row in rows for value in row]
    return bool(values) and all(value in (0.0, 1.0) for value in values)


def clustered_proportion_interval(
    rows: Sequence[Sequence[float]], *, confidence: float
) -> Interval:
    """Wilson interval of the proportion of 1s, at the effective sample size of ``rows``.

    ``rows`` holds one row per case, one 0 or 1 per trial. The estimate is the
    proportion over all trials. The effective sample size lies between the number of
    cases (trials of a case always agree) and the number of trials (they are
    uncorrelated). When nothing varies at all, the correlation cannot be estimated and
    every trial counts, as in :func:`effective_sample_size`.

    Raises:
        ValueError: there are no cases, a case has no trials, a trial is not 0 or 1,
            or ``confidence`` is outside (0, 1).
    """
    n_eff = effective_sample_size(rows)
    if not binary_rows(rows):
        raise ValueError("every trial of a proportion must be 0 or 1")
    values = [value for row in rows for value in row]
    estimate = math.fsum(values) / len(values)
    low, high = wilson_bounds(estimate, n_eff, confidence)
    return Interval(estimate=estimate, low=low, high=high)
