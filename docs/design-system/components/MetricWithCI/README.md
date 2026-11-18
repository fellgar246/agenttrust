# MetricWithCI

Any aggregate metric shown with its 95% confidence interval, its sample size and its threshold: the signature component of AgentTrust, because it makes uncertainty visible where other tools hide it.

- Parts: label and `n` (cases × trials) on top; the value in the `display` style; a 240px scale with the interval (`text-secondary` caps), the estimate (`text-primary` dot) and the threshold (dashed `text-primary` rule) on a `gridline` track; the bounds in `caption`; a DeltaBadge against the baseline.
- When the interval crosses the threshold, show an Inconclusive StatusBadge instead of coloring the value.
- When the category has no data, replace the value with "Not measured" and a hatched scale. Never show 0%.
- The value itself never takes a status color.
- The consumer provides the value, interval, `n`, threshold, scale range and baseline delta; the component never computes statistics.
