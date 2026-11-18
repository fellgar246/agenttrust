# DataTable

Dense lists of cases, trials and findings: headers on `surface-2`, numeric columns right-aligned with tabular figures, failed rows tinted with `status-critical-soft` in addition to their StatusBadge.

- Rows are `row-height` (36px) or `row-height-compact` (32px); cell padding `space-3`; hairline `border` between rows.
- Clicking a row (or Enter) opens the detail panel; j / k move between rows.
- Rates show their interval in `text-secondary` next to the value.
- IDs and taxonomy codes use `at-id` (mono).
- Virtualize above 200 rows. The consumer provides rows, column definitions and the row action.
