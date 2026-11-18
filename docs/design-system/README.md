# AgentTrust — design system

AgentTrust is an open-source platform for testing, attacking and gating AI agents before they reach production. Its interface is a tool for engineers reviewing evidence: dense, calm and unambiguous about verdicts. This system is the visual half of `docs/ui-guidelines.md` in the AgentTrust repository; when the two disagree, the guidelines win and this system is updated.

It applies first to the static HTML report (`agenttrust report --format html`, Core) and later to the web UI (Next.js + Tailwind + shadcn/ui, Stretch).

## Principles

1. **Evidence first.** Every verdict, finding or violation links to the trial and span that produced it, one click away.
2. **Color is information.** The interface is warm gray. Color appears only when it means something: state, severity, or the identity of a chart series. If removing a color loses nothing, remove it.
3. **Visible statistical honesty.** Every aggregate metric shows its confidence interval and `n`. "Not measured" never looks like 0%. `INCONCLUSIVE` never looks like `WARN`.
4. **List to detail without losing context.** Details open in a side panel; the list stays navigable by keyboard.
5. **One vocabulary.** The UI uses the same words as the CLI and the YAML files: run, trial, case, suite, finding, violation, gate, campaign. Taxonomy codes (`SEC-002`, `TOOL-007`) stay visible next to their names.
6. **Safe by default.** Agent output is hostile until proven otherwise: escaped, inert, with redactions visible as such.
7. **No decoration.** Borders instead of shadows, no gradients, no illustrations in working views. Motion only answers a user action and respects reduced motion.

## Content fundamentals

The interface speaks **English** (the project default); this brand book is written in English for the same reason.

- **Verdicts without adjectives.** "Gate failed: 2 of 7 conditions not met." Not "Something went wrong".
- **Never claim absolute safety.** "No findings in tested categories", with a link to the report limits. Not "Your agent is secure".
- **Numbers carry units and steady precision.** Percentages with one decimal, deltas in `pp`, latency in `ms` / `s`, costs with four decimals below $0.01.
- **One name through the whole flow.** The button "Promote to regression" produces the toast "Promoted to regression".
- **Actionable errors.** What happened, then how to fix it, with the command when one exists: "Judge `refund_quality` is uncalibrated (κ 0.42 < 0.60). Add labels with `agenttrust judges label` and recalibrate."
- **Sentence case everywhere.** No sustained capitals, no exclamation marks.

## Visual foundations

### Color

- Grounds: `page` behind everything, `surface-1` for panels, tables and charts, `surface-2` for headers, hovered rows, code and secondary buttons.
- Text always wears `text-primary` or `text-secondary`, never a status or series color. `text-muted` is for chart axes only: it is 3.5:1 on light surfaces.
- **Status** (`status-good`, `status-warning`, `status-serious`, `status-critical`) lives in icons, dots and markers, always beside a text label. `status-warning` and `status-serious` sit below 3:1 on light surfaces by design; the icon + label pairing is the mitigation. Soft tints (`status-*-soft`) sit behind badges, failed rows and callouts, with `text-primary` on top.
- States without a color of their own are told apart by icon and outline: `INCONCLUSIVE` uses a **dashed** `text-secondary` outline, `error` (infrastructure), `quarantined` and `not measured` are neutral.
- **Severity** = shape + color + name: critical square (`status-critical`), high diamond (`status-serious`), medium triangle (`status-warning`), low filled circle (`text-secondary`), info hollow circle (`text-muted`).
- **Charts** use `series-1` … `series-8` in that fixed order, never cycled. In comparisons the baseline is `series-1` and the candidate `series-2`. Scatter plots, heatmaps and small multiples carry at most three series. A series that *means* good or bad uses status tokens instead. The palette was validated for color-vision deficiency in both themes; `series-3`, `series-4` and `series-5` need direct labels or a table view on light surfaces.
- One primary action per view on `action-primary` with `on-action-primary`; destructive actions on `action-danger`.
- Keyboard focus is a 2px `focus-ring` outline with a 2px offset.

### Type

- **IBM Plex Sans** for the interface and **IBM Plex Mono** for machine data: run, trial and span IDs, taxonomy codes, payloads, YAML, commands. Mono is semantic, never decoration. Both are open-source (OFL); the HTML report embeds them so it works offline.
- Scale: `display` (32/40, verdicts and the headline metric only), `title` (22/28), `title-sm` (18/24), `body-lg` (16/24), `body` (14/20, the default), `body-sm` (13/20, dense tables), `caption` (12/16); `mono` (13/20) and `mono-sm` (12/16).
- Weights 400, 500 and 600 only. Tabular figures in numeric columns and axes; proportional figures for headline numbers. Reading lines stay under 80 characters.

### Space and shape

- A 4px grid: `space-1` (4) to `space-12` (48). Panel padding `space-4`, section gaps `space-6`, page gutters `space-8`.
- Radius follows hierarchy: `radius-sm` badges and chips, `radius-md` controls, `radius-lg` panels. Edges flush with the window get none.
- Controls are `control-height` (32px); table rows `row-height` (36px) or `row-height-compact` (32px).
- Borders (`border`) instead of shadows. `shadow-overlay` exists only for floating layers.

## Iconography

Lucide-style outline icons (the set shadcn/ui ships), 1.75px stroke, `icon-inline` (16px) beside text and `icon-heading` (20px) in headings, drawn in `currentColor` so they follow the text or status color. Status icons: circle-check (`PASS`), triangle-alert (`WARN`), circle-x (`FAIL`), circle-help (`INCONCLUSIVE`), server-crash (`error`), shuffle (`quarantined`), circle-dashed (`not measured`). There is no logo yet: the product name is set in Plex Sans 600.

## Components

| Component | What it is for |
|---|---|
| Button | Actions; one primary per view. |
| StatusBadge | The verdict of a run, trial, case or gate condition. |
| SeverityMarker | Severity of a finding as shape + color + name. |
| MetricWithCI | Any aggregate metric with its interval, `n` and threshold: the signature of the system. |
| DeltaBadge | Change against the baseline, with significance. |
| DataTable | Dense lists of cases, trials and findings, with failed rows tinted. |
| Callout | In-context messages: info, warning, critical. |
| RedactedValue | Redacted secrets and canary values shown as deliberate, inert chips. |

The components here are static HTML and CSS previews (`components/bundle.css`, classes prefixed `at-`). The React versions are built in the AgentTrust repository with the same names and classes.

## Accessibility

WCAG 2.1 AA: text 4.5:1 on its ground in both themes (contrasts are noted on each color token), non-text 3:1, no meaning carried by color alone, full keyboard navigation with a visible focus ring, reduced motion respected, and a table view for every chart.
