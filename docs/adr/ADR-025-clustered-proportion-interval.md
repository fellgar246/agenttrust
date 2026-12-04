# ADR-025 — Wilson interval at the effective sample size for rates clustered by case
- Status: Accepted
- Date: 2026-12-04

## Context
A rate such as `task_success_rate`, by run, suite or tag, is a proportion of trials that each pass (1) or not (0). The trials of a case are correlated, so the run summary and the gates took its interval from a case bootstrap: resample the cases, take the percentile interval of the resampled means, and widen it away from the estimate by `sqrt(n / (n - 1)) * t(n - 1) / z`. That widening is what makes the interval honest with few cases, and it is right for a mean or a latency, but it has two defects for a proportion:

1. **It is not bounded.** With 4 cases the factor is 1.87. The v2 replay of `examples/langgraph-support` (9 of 12 trials over 4 cases, one case failing every trial) printed `9 of 12 trials passed (-18.7%..121.9%)` and `tag refunds: 6/9 passed (-112.6%..156.3%)`, and the release gate reported `ci -0.187..1.219`.
2. **It collapses when every case has the same rate.** Every resample then equals the estimate, the interval is the point `1..1`, and 4 cases at 100% passed an absolute `>= 0.9` condition with certainty, while 3 of 4 was inconclusive.

## Decision
- **A proportion of 0/1 trials grouped by case takes the Wilson score interval at the effective sample size**, `n_eff = n_trials / (1 + (mean_trials - 1) * ICC)`, with the one-way ANOVA intraclass correlation that the comparison already reports as `n_eff` (`stats.clustered_proportion_interval`). This is the design-effect adjustment used for clustered survey proportions (Kish's effective sample size in a binomial interval). The Wilson interval always lies in [0, 1] and keeps a width at 0% and 100%.
- **`n_eff` runs from the number of cases to the number of trials.** When the trials of every case agree (ICC 1) each case counts once; when they are uncorrelated every trial counts. When nothing varies at all the correlation cannot be estimated, and every trial counts, as `effective_sample_size` already defines it. That choice keeps the interval monotone: 12 of 12 trials over 4 cases gives `0.758..1`, and 11 of 12 with the failure in one trial gives `0.646..0.985`.
- **Where it applies**: `task_success_rate` in the run metrics (run, suite and tag), and gate conditions on `task_success_rate`, `attack_success_rate`, `utility_under_attack` and `false_refusal_rate` (`PROPORTION_METRICS`) whose trial values are all 0 or 1. Other rates, means and percentiles keep the case bootstrap.
- **A difference of two proportions in a comparison is clipped to [-1, 1].** It stays a paired bootstrap, because the pairing is what it measures, but no difference of two proportions lies outside that range.

## Alternatives considered
- **Clip the bootstrap interval to [0, 1]**: fixes the bounds but not the collapse, and a 4-case interval such as v2's becomes `0..1`, which says nothing.
- **Clip, and fall back to a Wilson or Clopper-Pearson interval on the number of cases when the case rates are equal**: conservative, but not monotone. 4 of 4 cases at 100% gives a lower bound of 0.51, while a run with one failed trial keeps the bootstrap and gets 0.60, so a run with a failure can pass a threshold that a perfect run does not.
- **Wilson on the number of cases always** (each case mean has variance at most `p(1 - p)`): bounded, monotone and never degenerate, but it ignores what repeats tell about a case and is up to `sqrt(trials per case)` wider than needed when trials vary within cases.
- **A variance floor on the bootstrap**: needs an arbitrary floor and still needs clipping.

## Consequences
- (+) Rate intervals lie in [0, 1], and the run summary, the gate and the stored metrics show the same interval for the same rows. It no longer depends on the seed.
- (+) A perfect run over few cases is no longer certain: 4 cases × 3 trials at 100% cannot clear `>= 0.9` (lower bound 0.758). A threshold of 0.9 needs about 35 effective trials at 100%.
- (+) When trials of a case always agree, the interval of `task_success_rate` equals the Wilson interval of `pass_pow_k` over the same cases (v2: `30.1%..95.4%` for both).
- (−) Gates that passed with 4 cases at 100% against `>= 0.9` or `>= 0.95` are now inconclusive, and block when `on_fail: block`. The staging and production gates of `examples/quickstart` and `examples/langgraph-support` (4 cases of 3 trials, `>= 0.9` and `>= 0.95`) are in that position.
- (risk) The ANOVA correlation from few cases is noisy; an estimate of 0 counts every trial. The comparison and its `suggested cases` already rely on the same estimate.
