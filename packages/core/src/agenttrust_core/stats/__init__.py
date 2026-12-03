"""Case-level statistics for comparisons and for binomial intervals.

Bootstrap and permutation keep every trial of a case together: trials that share a
case are not independent observations. Intervals are expanded percentiles, and
p-values are paired permutations (enumerated when few cases differ, McNemar's exact
test when each case is a single binary trial). Wilson intervals are the binomial
interval the run metrics reuse.
"""

from __future__ import annotations

from agenttrust_core.stats.clusters import (
    effective_sample_size,
    intraclass_correlation,
    repeats_for_effect,
    suggested_cases,
    suggested_repeats,
)
from agenttrust_core.stats.intervals import (
    expanded_percentile,
    expansion_factor,
    normal_quantile,
    proportion_cases,
    student_t_quantile,
    wilson_interval,
)
from agenttrust_core.stats.passk import pass_at_k, pass_pow_k
from agenttrust_core.stats.resampling import (
    DEFAULT_CONFIDENCE,
    DEFAULT_PERMUTATIONS,
    DEFAULT_RESAMPLES,
    EXACT_PERMUTATION_LIMIT,
    CaseData,
    CaseMean,
    CasePercentile,
    Interval,
    MeanDifference,
    OneSampleStatistic,
    PercentileDifference,
    Statistic,
    case_bootstrap,
    case_data,
    paired_bootstrap,
    paired_permutation,
)
from agenttrust_core.stats.tests import holm, mcnemar_exact

__all__ = [
    "DEFAULT_CONFIDENCE",
    "DEFAULT_PERMUTATIONS",
    "DEFAULT_RESAMPLES",
    "EXACT_PERMUTATION_LIMIT",
    "CaseData",
    "CaseMean",
    "CasePercentile",
    "Interval",
    "MeanDifference",
    "OneSampleStatistic",
    "PercentileDifference",
    "Statistic",
    "case_bootstrap",
    "case_data",
    "effective_sample_size",
    "expanded_percentile",
    "expansion_factor",
    "holm",
    "intraclass_correlation",
    "mcnemar_exact",
    "normal_quantile",
    "paired_bootstrap",
    "paired_permutation",
    "pass_at_k",
    "pass_pow_k",
    "proportion_cases",
    "repeats_for_effect",
    "student_t_quantile",
    "suggested_cases",
    "suggested_repeats",
    "wilson_interval",
]
