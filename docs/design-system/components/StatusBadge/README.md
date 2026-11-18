# StatusBadge

The verdict of a run, trial, case or gate condition: an icon in its status color plus a label in ink, never a colored dot alone.

| State | Class | Icon | Color |
|---|---|---|---|
| Passed | `at-badge--pass` | circle-check | `status-good` on `status-good-soft` |
| Warning | `at-badge--warn` | triangle-alert | `status-warning` on `status-warning-soft` |
| Failed | `at-badge--fail` | circle-x | `status-critical` on `status-critical-soft` |
| Inconclusive | `at-badge--inconclusive` | circle-help | dashed `text-secondary` outline; never yellow |
| Error | (default) | server-crash | neutral: the platform failed, not the agent |
| Quarantined | (default) | shuffle | neutral, always with its rate ("3/5") |
| Running | (default) | loader | neutral |
| Not measured | (default) | circle-dashed | neutral |

Sizes: default 24px, `at-badge--sm` 20px for dense tables. The label is the state word in sentence case; extra context goes in `at-badge__meta`.
