# DeltaBadge

The change of a metric against the baseline: an arrow icon in a status color, the signed value with its unit in ink, and the significance.

- `at-delta--good` (improvement, `status-good`), `at-delta--bad` (regression, `status-critical`), `at-delta--ns` (not significant, neutral, labeled "not significant").
- Which direction is good depends on the metric (more latency is worse); the metric registry declares it, never the view.
- Units: `pp` for rates, `ms` / `s` for latency, `$` for cost.
