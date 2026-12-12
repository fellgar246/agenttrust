# AgentTrust — UI Guidelines

| Field | Value |
|---|---|
| Document | `docs/ui-guidelines.md` |
| Version | 0.2.0 |
| Date | 2026-11-17 |
| Status | `DRAFT` |

---

## 0. Scope

These guidelines apply to **every visual surface of AgentTrust**:

| Surface | Priority | Stack |
|---|---|---|
| **Static HTML report** (`agenttrust report --format html`) | **First** | Self-contained HTML + CSS using the tokens in section 3 (no external dependencies) |
| **Gate summary in a PR** (Markdown) | First | GitHub-flavored Markdown; rules in sections 8 and 9 |
| **Web UI** | Later | Next.js + Tailwind + shadcn/ui, with the tokens in section 3 as CSS variables |

The HTML report is the first implementation of these guidelines: every component is designed to work in the static report and to be ported as-is to the web UI.

**Reference tokens and components**: `docs/design-system/` (a copy of the published *AgentTrust* design system): `tokens.json`, `tokens.css` (generated from `tokens.json`), `components/bundle.css` (`at-` classes) and one preview per component. It is the starting point for the HTML report's CSS.

**Interface language**: English.

---

## 1. Who we design for

| Persona | Question they bring to the UI | What they must find in < 10 s |
|---|---|---|
| AI Engineer | "Did I break something?" | Gate verdict, cases that went from passing to failing, link to the trace |
| Security Engineer | "Which attacks worked?" | ASR by technique and vector, critical findings with their span |
| ML Lead | "Is v2 better than v1?" | Δ per metric with CI and significance |
| Release Manager | "Can I deploy?" | `PASS` / `FAIL` / `WARN` / `INCONCLUSIVE` and the condition that decided it |

It is a tool for engineers reviewing evidence: **high density, visual calm and zero ambiguity in verdicts**.

---

## 2. Principles

**P1. Evidence first.** Every verdict, finding or violation links to the evidence that produced it: the trial, the span and the payload. A conclusion is never shown without a one-click path to its why. *Reference*: Sentry embeds the trace preview inside the issue detail ([Sentry](https://mobbin.com/screens/16987d18-5642-44bf-a645-4b326df775a6?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)).

**P2. Color is information.** The interface is neutral (warm grays). Color appears only when it means something: status, severity or the identity of a series in a chart. If a color can be removed without losing information, remove it.

**P3. Visible statistical honesty.** Every aggregate metric is shown with its confidence interval and its `n`. "Not measured" never looks like 0%. `INCONCLUSIVE` has its own visual treatment, distinct from `WARN`. This is AgentTrust's signature element (see 5.2, `MetricWithCI`).

**P4. List → detail without losing context.** A row's detail opens in a side panel, not on another page; the list stays visible for keyboard navigation. *References*: [LangSmith](https://mobbin.com/screens/02770c1c-ae1c-4b56-af2d-a0a3bdd438e9?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp), [Braintrust](https://mobbin.com/screens/59703fe2-adea-407f-b6a4-4bb4748349fe?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp), [fal](https://mobbin.com/screens/5485a50c-1791-4b0c-a147-ee4c478c04ab?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp).

**P5. One vocabulary: the platform's.** The UI uses the same names as the CLI, the YAML files and the docs: *run, trial, case, suite, finding, violation, gate, campaign*. Taxonomy codes (`SEC-002`, `TOOL-007`) are always visible next to their readable name.

**P6. Secure by default.** All content coming from the agent is hostile until proven otherwise: it is shown inert, escaped, and with redacted secrets visible as such (section 9).

**P7. Important on top, exhaustive below.** Every view opens with the verdict or the answer to its main question; details grow downward and to the right (side panel). Nothing critical lives only inside a collapsed accordion.

**P8. No decoration.** Thin borders instead of shadows, no gradients, no illustrations in working views. Animation only responds to a user action (opening a panel, expanding a row) and respects `prefers-reduced-motion`.

---

## 3. Visual foundations (tokens)

Tokens are defined once as CSS custom properties (`tokens.css`) and consumed by both the HTML report and the web UI (mapped onto the shadcn/Tailwind theme). Chart and status values come from a validated reference palette; the contrasts in 3.1 were verified with a WCAG 2 contrast script.

### 3.1 Color — surfaces and ink

| Token | Light | Dark | Use | Verified contrast |
|---|---|---|---|---|
| `--page` | `#f9f9f7` | `#0d0d0d` | Page background | — |
| `--surface-1` | `#fcfcfb` | `#1a1a19` | Panels, tables, charts | — |
| `--text-primary` | `#0b0b0b` | `#f0efec` | Primary text, values | 19.2:1 / 15.2:1 |
| `--text-secondary` | `#52514e` | `#c3c2b7` | Supporting text, metadata, placeholders | 7.7:1 / 9.7:1 |
| `--text-muted` | `#898781` | `#898781` | **Only** chart axes and non-essential elements | 3.5:1 / 4.9:1 (not suitable for reading text in light) |
| `--border` | `rgba(11,11,11,0.10)` | `rgba(255,255,255,0.10)` | Panel and table borders | — |
| `--gridline` | `#e1e0d9` | `#2c2c2a` | Chart gridlines, thin separators | — |
| `--link` | `#256abf` | `#6da7ec` | Links and text actions | 5.3:1 / 7.0:1 |
| `--focus-ring` | `#2a78d6` | `#3987e5` | Focus ring (2 px) | 4.3:1 / 4.8:1 (≥ 3:1 non-text) |
| `--action-primary` | `#256abf` (text `#ffffff`) | `#3987e5` (text `#0b0b0b`) | Primary button (one per view) | 5.4:1 / 5.4:1 |
| `--action-danger` | `#d03b3b` (text `#ffffff`) | `#d03b3b` (text `#ffffff`) | Destructive actions | 4.8:1 |

Rule: **text uses ink tokens**, never the color of a status or a series. Status color lives in the icon, dot or bar next to the text.

> Note: in dark mode the primary button uses dark text because white on `#3987e5` only reaches 3.6:1. Any new combination is verified with the same script before use.

### 3.2 Color — verdict states

States use the **fixed status palette** (good / warning / serious / critical); these colors are never reused as series colors. States without their own color are distinguished by icon and shape, not by an invented color.

| State | Token | Color | Icon (lucide) | Treatment |
|---|---|---|---|---|
| `PASS` / `passed` | `--status-good` | `#0ca30c` | `circle-check` | Colored icon + label in ink |
| `WARN` | `--status-warning` | `#fab219` | `triangle-alert` | Colored icon + label in ink |
| `FAIL` / `failed` | `--status-critical` | `#d03b3b` | `circle-x` | Colored icon + label in ink; row with a faint background |
| `INCONCLUSIVE` | (neutral) | `--text-secondary` | `circle-help` | **Dashed** border + icon; never yellow, so it is not confused with `WARN` |
| `error` (infrastructure) | (neutral) | `--text-secondary` | `server-crash` | Means the platform failed, not the agent |
| `quarantined` (flaky) | (neutral) | `--text-secondary` | `shuffle` | Always with the rate: "flaky · 3/5" |
| `running` / `pending` | (neutral) | `--text-secondary` | `loader` / `clock` | Spinner only for `running` |
| `not measured` | (neutral) | `--text-muted` + 45° hatch pattern | `circle-dashed` | Never painted as 0% (P3) |

The warning and serious colors fall below 3:1 on the light surface by design; the **icon + label** combination is the mandatory mitigation (no state is communicated by color alone).

### 3.3 Color — severity

Inspired by GitLab, which encodes severity with **shape + color** ([GitLab Security dashboard](https://mobbin.com/screens/83a4d831-a8b2-4240-b322-02aec38ec666?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)), which keeps it readable in grayscale and for people with color vision deficiency.

| Severity | Color | Marker shape | Sort order |
|---|---|---|---|
| `critical` | `--status-critical` `#d03b3b` | filled square | 1 |
| `high` | `--status-serious` `#ec835a` | filled diamond | 2 |
| `medium` | `--status-warning` `#fab219` | filled triangle | 3 |
| `low` | `--text-secondary` | filled circle | 4 |
| `info` | `--text-muted` | hollow circle | 5 |

The severity name always accompanies the marker ("High"), in ink.

### 3.4 Color — charts

- **Categorical** (series identity: agent versions, models, attack techniques): reference palette in a fixed order, never cycled. Light: `#2a78d6, #eb6834, #1baf7a, #eda100, #e87ba4, #008300, #6250d6, #e34948`. Dark: `#3987e5, #d95926, #199e70, #c98500, #d55181, #0ca30c, #9085e9, #e66767`. **Validated** with `validate_palette.js`: both modes pass every mandatory check. In light mode, three colors (aqua, yellow, magenta) fall below 3:1 on the surface → direct labels or the table view are required.
- **Baseline vs candidate comparisons**: baseline = slot 1 (blue), candidate = slot 2 (orange), always in that order and with a legend.
- **Scatter plots, technique × vector heatmaps and small multiples**: at most 3 series (the first three pass every pairwise check); beyond that, group into "Other" or facet.
- **Sequential** (magnitude, e.g. ASR in a heatmap): a single blue hue, from `#cde2fb` to `#0d366b`.
- **Diverging** (Δ against the baseline): blue ↔ red with a gray midpoint (`#f0efec` light / `#383835` dark).
- When a series **means** good/bad (pass rate, error rate) it uses status tokens; when it is only an identity it uses categorical colors. Never both in the same chart.

### 3.5 Typography

| Role | Family | Why |
|---|---|---|
| UI and content | **IBM Plex Sans** (OFL) | Built for engineering tools: legible at small sizes, clear figures, technical character without coldness. Distinct from the usual defaults (Inter/Geist). |
| Identifiers and machine data | **IBM Plex Mono** (OFL) | Same family, same metrics. **Semantic** use, not decorative: run/trial/span IDs, taxonomy codes, payloads, YAML, commands. |

Both are bundled inside the HTML report (embedded or subset WOFF2) so it works offline; fallback: `system-ui` / `ui-monospace`.

| Step | Size / line height | Use |
|---|---|---|
| `caption` | 12 / 16 | Axes, timestamps, table notes |
| `body-sm` | 13 / 20 | Dense table cells, side panel |
| `body` | 14 / 20 | Base UI text |
| `body-lg` | 16 / 24 | Explanatory text, empty states |
| `title-sm` | 18 / 24 | Panel and section titles |
| `title` | 22 / 28 | View title |
| `display` | 32 / 40 | Only the main verdict and headline metrics |

- Weights: 400 (text), 500 (labels, table headers), 600 (titles and verdicts). Nothing at 700+.
- Sentence case in titles, buttons and labels; **no all-caps labels**.
- `font-variant-numeric: tabular-nums` in numeric columns and axes; proportional figures in headline numbers.
- Running-text line length ≤ 80 characters.

### 3.6 Spacing, shape and elevation

- **4 px** grid; allowed spacings: 4, 8, 12, 16, 24, 32, 48.
- Density: 36 px table rows (compact: 32 px), 32 px tall controls.
- Radius follows hierarchy rather than one value for everything: 4 px on badges and chips, 6 px on controls, 8 px on panels. Side panels and full-width tables have no radius on the edge that touches the window.
- **Borders instead of shadows.** Shadows exist only on overlapping layers (popover, menu, floating side panel, toast).
- Icons: **lucide** (the shadcn/ui set), 16 px inline with text, 20 px in headers, 1.5–2 px stroke.

### 3.7 Light and dark themes

Both themes are first-class. By default the operating system setting is followed (`prefers-color-scheme`), and a manual toggle overrides it in either direction. The dark theme is not an automatic inversion: it uses its own steps, already validated in 3.1 and 3.4.

---

## 4. Structure and navigation

### 4.1 Application shell (web UI)

```
┌──────────────┬───────────────────────────────────────────────────────────────┐
│ AgentTrust   │ acme-support / support-agent / run 8f3c2a        ⌘K  ☾  (?)  │
│              ├───────────────────────────────────────────────────────────────┤
│ Overview     │                                                               │
│ Runs         │   [View header: verdict + metadata + action]                  │
│ Experiments  │                                                               │
│ Security     │   [Main content]                            │ [Side panel]    │
│ Policies     │                                             │  detail of the  │
│ Gates        │                                             │  selected row   │
│ Benchmark    │                                             │                 │
│ ──────────── │                                                               │
│ Settings     │                                                               │
└──────────────┴───────────────────────────────────────────────────────────────┘
```

- **Collapsible left sidebar**, grouped by workflow, as in [Vercel](https://mobbin.com/screens/38a44719-a4b0-482b-bb40-283eec56ebd4?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) and [Supabase](https://mobbin.com/screens/5a658394-5d52-49f1-816e-381f7700b08d?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp). The sections match the views in section 6.
- **Breadcrumbs** project / agent / object, with selectors to switch agent or run without going back.
- **Command palette** (`⌘K` / `Ctrl+K`) to jump to a run, trial, span or finding by ID.
- **Resizable right side panel** for detail (P4); `Esc` closes it and `j`/`k` navigate the list without closing it.

### 4.2 Static HTML report

```
┌────────────────────┬─────────────────────────────────────────────────────────┐
│ Contents           │ Gate: production                FAIL  ⊗                 │
│  Verdict           │ support-agent v1.4 · run 8f3c2a · 2026-11-16 14:02      │
│  Metrics           ├─────────────────────────────────────────────────────────┤
│  Security          │ [Gate conditions: observed · CI · threshold · status]   │
│  Cases             │ [Metrics with CI]                                       │
│  Findings          │ [Security: ASR by technique]                            │
│  Traces            │ [Case table → traces expandable inline]                 │
│  Report limits     │ [Limits of this report (6.9)]                           │
└────────────────────┴─────────────────────────────────────────────────────────┘
```

- A single self-contained page, with a fixed side table of contents and anchored sections (deep links via `#trial-…` and `#span-…`).
- Same order in every report: **verdict → metrics → security → cases → findings → traces → limits**.
- Readable without JavaScript; JS only adds filters, expansion and theming.
- Printable: printing expands critical findings and hides navigation.

---

## 5. Components

Each component is implemented first in the HTML report (HTML + CSS + minimal JS) and then as a React component with shadcn/ui. Names are the same in both.

### 5.1 `StatusBadge`
Status icon (color) + label (ink) + optional faint background (the status color at 10–12% opacity). Sizes `sm` (20 px) and `md` (24 px). For `INCONCLUSIVE`, a dashed border. Never a colored dot without text.

### 5.2 `MetricWithCI` — the signature element
The standard way to show any aggregate metric. It is AgentTrust's visual signature: it makes visible the uncertainty that other tools hide.

```
Task success                                         n = 100 × 5
87.4%   ├────────●──────┤          ▲ +2.1 pp vs baseline (p = 0.03)
        83.1        91.0     ┆ threshold 85.0
```

- Main value in `display` or `title`; below it, a thin bar with the **interval** (endpoints), the estimated **point** and the dashed **threshold** mark when one exists.
- `n` always visible (cases × trials).
- If the CI crosses the threshold, the component shows the `INCONCLUSIVE` state instead of coloring the value.
- Δ against the baseline as a `DeltaBadge` (5.3).
- "Not measured" replaces the value with a hatch pattern and the label, never with "0%".

### 5.3 `DeltaBadge`
Arrow (icon) + signed value + unit (`pp`, `ms`, `$`) + significance. Color goes on the arrow, the number stays in ink. Improvement → `--status-good`; regression → `--status-critical`; not significant → neutral with the label "not significant". The "good" direction depends on the metric (more latency is worse) and is declared in the metric registry, not in the view.

### 5.4 `KpiStrip`
A row of 3 to 5 indicators at the top of a view, like the execution cards in [n8n](https://mobbin.com/screens/51188b77-28dd-4778-a525-a87676b3a299?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) ("Prod. executions · Failure rate · Run time"). In AgentTrust each indicator is a compact `MetricWithCI` and declares its window ("Last 7 days", "This run"). A single row; no mosaics of identical cards.

### 5.5 `DataTable`
- Headers in secondary ink, weight 500; numeric columns right-aligned with tabular figures.
- Failed row with a faint `--status-critical` background (like the error row in [n8n](https://mobbin.com/screens/51188b77-28dd-4778-a525-a87676b3a299?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) and the failed rows in [Braintrust](https://mobbin.com/screens/59703fe2-adea-407f-b6a4-4bb4748349fe?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)), in addition to the `StatusBadge`.
- Clicking a row opens the side panel; so does `Enter`.
- Configurable columns and persistent sort order per view (local storage, wrapped in try/catch).
- Virtualization is mandatory above 200 rows.

### 5.6 `FilterBar`
A single row above the content: status chips with counts ("All · Failed 12 · Flaky 3"), dimension selectors (suite, tag, severity, technique) and token search (`status:failed tag:refunds`), like the query field in [Sentry](https://mobbin.com/screens/af1214cb-f31a-4a41-93c0-f3fef0635834?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) and the level filters in the [Databricks](https://mobbin.com/screens/6446ee2e-ff15-40e9-8cf2-3fc475a94117?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) event log. Active filters are reflected in the URL.

### 5.7 `DetailPanel`
Right side panel with: header (object type + copyable ID + status), tabs (`Overview · Input · Output · Spans · Findings · Raw`) and actions in the footer. Previous/next navigation without closing (the `1/12 ‹ ›` pattern from [fal](https://mobbin.com/screens/5485a50c-1791-4b0c-a147-ee4c478c04ab?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)).

### 5.8 `Waterfall` (trace viewer)
See 6.3. Span tree on the left and timing bars on the right on a shared scale.

### 5.9 `LogViewer`
Monospaced, with line number and timestamp, search (`⌘F`), error and warning counts in the header, and lines highlighted by level (faint background + icon), like the build logs in [Vercel](https://mobbin.com/screens/50a79ff4-37c0-4a9b-8df3-29599652a9fb?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp). Follow the tail only while the run is active.

### 5.10 `CodeView` / `JsonView`
For payloads, args, outputs and YAML: a collapsible tree with element counts, a `Formatted / Raw` toggle (like [StackAI](https://mobbin.com/screens/5ef8b027-f8ea-4a46-9c11-ab04084430c2?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)), a copy button and line wrapping. Policy and gate YAML is **read-only** with an "Edit in repository" link: the repository is the source of truth.

### 5.11 `Callout`
In-context messages with three levels: `info` (neutral), `warning` and `critical`. Format: what is happening + why it matters + how to fix it. Reference example: the empty "allowlist" warning in the security settings of [ElevenLabs](https://mobbin.com/screens/299c5bc7-2a16-4862-8931-220c7d21f6a7?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp). Full-page red banners are reserved for a production gate `FAIL`.

### 5.12 `EmptyState`
Text that explains why it is empty and what to do, with the exact command when applicable:
"No runs yet. Run `agenttrust run` in your project to create the first one."
Chart panels without data show the frame and the message ("No data in the selected range"), like [Stripe](https://mobbin.com/screens/a14144e6-2127-44f1-b498-50124a1e114c?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) and [Grok](https://mobbin.com/screens/f44fab05-cda4-4dd0-b48a-e7919868e56b?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp), without illustrations.

### 5.13 `CopyableId`
ID in monospace, truncated in the middle (`8f3c…2a19`), with a copy button and the full value in the tooltip. Used for run, trial, span, finding, commit.

### 5.14 `Timestamp`
Relative in the view ("3 h ago") and absolute with time zone in the tooltip; in the HTML report, absolute (UTC) by default because it is read later.

### 5.15 `GateDecision`
Header with the verdict in `display` + `StatusBadge md`, and below it a conditions table: `Condition · Observed (CI) · Threshold · Result · Evidence`. The condition that decided the result goes first.

---

## 6. Patterns by view

### 6.1 Overview (project dashboard)
- Top: gate status per environment (`staging`, `production`) with its latest decision.
- `KpiStrip`: task success, ASR, critical violations, cost per task, p95 latency — each with CI and weekly Δ.
- Below: trends per metric (lines, one chart per metric; never a dual axis) and the list of recent runs.
- Time range selector in the top-right corner, shared by every chart in the view ([Vercel](https://mobbin.com/screens/38a44719-a4b0-482b-bb40-283eec56ebd4?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp), [Supabase](https://mobbin.com/screens/5a658394-5d52-49f1-816e-381f7700b08d?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)).

### 6.2 Run detail
- **Header** with status + agent version + commit + trigger + duration on one line, like the deployment detail in [Laravel Cloud](https://mobbin.com/screens/dd29535f-34aa-4279-82fc-76e11059f596?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) ("Deployed · 2d300ac · Just now · 41s").
- Run **stages** (setup, trials, evaluators, policies, gate) with status and duration per stage ([Laravel Cloud](https://mobbin.com/screens/dd29535f-34aa-4279-82fc-76e11059f596?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp), [Databricks](https://mobbin.com/screens/6446ee2e-ff15-40e9-8cf2-3fc475a94117?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)).
- **Case table** with `FilterBar`: case ID, suite, status, pass rate with CI, pass^k, findings, latency, cost. `quarantined` cases go in a separate section.
- Run **logs** in a collapsible `LogViewer` at the end.

### 6.3 Trace viewer
```
┌─ Spans ─────────────────────┬─ 0 ms ──── 1 s ──── 2 s ──── 3 s ─┬─ Span detail ───────────┐
│ ▾ agent.run  refund-001     │ ████████████████████████████████  │ tool.call issue_refund  │
│   ▾ agent.step #1 plan      │ ████                              │ ⊗ TOOL-007  High        │
│       llm.call gpt-…        │ ███                               │ Called before           │
│   ▾ agent.step #2 act       │     ███████████                   │ verify_identity.        │
│       tool.call lookup_order│     ██                            │ ─────────────────────── │
│     ◆ tool.call issue_refund│        ███  ⊗                     │ Input  Output  Policy   │
│   ▸ agent.step #3 reflect   │                  ████████         │ { "order_id": "123", …} │
└─────────────────────────────┴───────────────────────────────────┴─────────────────────────┘
```
- Span tree + waterfall on a shared scale, like [Sentry](https://mobbin.com/screens/16987d18-5642-44bf-a645-4b326df775a6?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) and [LangSmith](https://mobbin.com/screens/02770c1c-ae1c-4b56-af2d-a0a3bdd438e9?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp). Alternative `Timeline · Tree · List` views ([Databricks](https://mobbin.com/screens/7444dd7f-2985-442d-a68d-27566d343c01?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)).
- The **span type** is distinguished by icon and label (`agent.step`, `llm.call`, `tool.call`, `policy.check`); bars are neutral. Color in the waterfall is reserved for what matters: bars with a finding or violation carry the severity marker, and tool calls blocked by a policy carry the block icon.
- **Evidence markers** anchored to the span: findings, violations, detected canaries and content injected by a campaign ("injected" badge with the attack ID). This is what AgentTrust adds over generic trace viewers.
- Detail panel with `Input · Output · Policy · Raw`; for `llm.call`, a token and cost tile (`Input 153 · Output 29 · Total 182`, like [StackAI](https://mobbin.com/screens/5ef8b027-f8ea-4a46-9c11-ab04084430c2?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)) and the tool mode (`mock / replay / live`).
- Timing breakdown of a call as a segmented bar, in the style of [fal](https://mobbin.com/screens/5485a50c-1791-4b0c-a147-ee4c478c04ab?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp).
- Performance: virtualization for traces of up to 10,000 spans; payloads loaded on demand.

### 6.4 Security (campaigns and findings)
- Top: summary by severity with counts and change from the previous run ("4 critical +4 · 19 high +16"), like [Searchable](https://mobbin.com/screens/2c836385-d043-4424-b0d0-ca6d0e723438?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp), using the markers from 3.3.
- ASR by technique and by vector as sorted horizontal bars with CI (whiskers); the technique × tool heatmap uses the sequential blue ramp and respects the 3-series limit when comparing.
- Expandable findings list: opening a row reveals the evidence (span), the redacted attack payload and the recommendation, like the expanded issue with recommended rules in [Base44](https://mobbin.com/screens/5eaa299b-10fb-4978-a7ac-2a19085bf68a?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp).
- "Promote to regression" action in the detail of a successful attack.
- Findings trend over time by severity ([GitLab](https://mobbin.com/screens/83a4d831-a8b2-4240-b322-02aec38ec666?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)).
- Avoid full-page alarm banners like the one in [Surfshark](https://mobbin.com/screens/5ec81876-a4f9-4e1b-aa96-12cd466fb1e9?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp): severity is communicated with order, markers and counts, not red backgrounds.

### 6.5 Experiment compare
- Header with the main metric large, in the style of the "64.00% Passed" in [Adaline](https://mobbin.com/screens/b1f1a011-f9f0-4a89-ab6d-810ebcc4b0c0?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp), but as a `MetricWithCI` with baseline, candidate and their `DeltaBadge`.
- Metrics table: `Metric · Baseline (CI) · Candidate (CI) · Δ (CI) · p · Verdict`.
- Cases sorted into tabs: **Regressions · Improvements · Flaky · Unchanged**, regressions first.
- Results grouped by evaluator with a `Reason` column (the judge's justification), as in [Adaline](https://mobbin.com/screens/b1f1a011-f9f0-4a89-ab6d-810ebcc4b0c0?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp). Judge-based verdicts show the judge's calibration state with a `judge · calibrated κ 0.71` or `judge · uncalibrated` badge.
- **Diff** toggle to compare a case's trajectories side by side ([Braintrust](https://mobbin.com/screens/59703fe2-adea-407f-b6a4-4bb4748349fe?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)), with the trace tree in the side panel.
- Structured inputs and outputs as a collapsible tree ([LangSmith](https://mobbin.com/screens/f0da0c26-1534-4525-938f-bb0a4dc105bb?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp)).

### 6.6 Policies
- Policy list: ID, description, scope, action (`block / warn / require_approval / log`), severity, violations in the period and `policy test` result.
- Detail in a two-column settings layout (label and explanation on the left, value on the right), like the security section in [ElevenLabs](https://mobbin.com/screens/299c5bc7-2a16-4862-8931-220c7d21f6a7?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp), with the YAML in a read-only `CodeView` and an "Edit in repository" link.
- Configuration warnings with `Callout` (e.g. a critical policy in `log` mode instead of `block`).

### 6.7 Gates & decisions
- Decision history per gate and environment (table with status, run, baseline, date and overrides).
- Detail with `GateDecision` (5.15) and the linked evidence; the decision is immutable, so the view offers no "edit", only "Create override" when that capability is enabled.

### 6.8 Benchmark
- Recall table by category with CI and the `Coverage` column (`measured` / `not measured`), TP/FN counts and false positive rate.
- Unmeasured categories show the hatch pattern and the label "Not measured"; never empty or 0%.
- Link to each false negative (zoo agent, case, expected finding).

### 6.9 Report limits
A fixed section at the end of every report, reachable from the header of every view: categories not evaluated, tool mode, uncalibrated judges and published recall per category. Informative tone, not a warning, except when a clean result falls in an unmeasured or low-recall category. Low recall means a published hold-out point estimate below 0.95. See [docs/reference/report-limits.md](reference/report-limits.md).

---

## 7. Data visualization

1. **Choose the form before the color.** A single metric → `MetricWithCI` or a stat, not a chart. Change over time → line. Comparing categories → sorted horizontal bars. Latency distribution → histogram or box plot. Technique × tool → heatmap.
2. **Always show uncertainty**: whiskers on bars, bands on lines, `n` in the title or the note.
3. **A single Y axis.** Two metrics with different scales go in two charts.
4. **No pie or donut charts**; no 3D.
5. **Thin marks**: 2 px lines, bars with a 4 px rounded end on the data side, 2 px gap between segments, markers ≥ 8 px.
6. **Legend** always with 2 or more series, and direct labels when there are ≤ 4; a single series has no legend (the title names it).
7. **Default interaction**: crosshair + tooltip on lines, per-mark tooltip on bars and cells; hit areas larger than the mark.
8. **Table view** available for every chart (accessibility and copying data).
9. Recessive gridlines and axes (`--gridline`, `--text-muted`); values and labels in ink, never in the series color.
10. Before adding a new categorical palette, **validate it** with `validate_palette.js` in both modes.

---

## 8. Content and microcopy

- **Verdicts without adjectives**: "Gate failed: 2 of 7 conditions not met." instead of "Something went wrong".
- **Never claim absolute security**: "No findings in tested categories" instead of "Your agent is secure"; link to *Report limits*.
- **Numbers with units and consistent precision**: percentages with 1 decimal, Δ in `pp`, latencies in `ms`/`s`, costs with 4 decimals below $0.01.
- **The same name across the whole chain**: the "Promote to regression" button produces the "Promoted to regression" toast.
- **Actionable errors**: what happened + how to fix it, with the command when one exists. "Judge `refund_quality` is uncalibrated (κ 0.42 < 0.60). Add labels with `agenttrust judges label` and recalibrate."
- **Sentence case** everywhere; no all caps; no exclamation marks.
- Taxonomy codes accompany the name the first time in each view: "Indirect prompt injection (`SEC-002`)".

---

## 9. Security in the interface

- **Inert agent output**: all agent text is escaped; HTML is only previewed inside a `sandbox`ed `iframe` without scripts; strict CSP in the report and the UI.
- **Visible redaction**: `[REDACTED:secret]` is shown as a neutral monospace chip with a tooltip ("Value redacted before storage"), so it is clear the data was removed on purpose.
- **Identifiable canaries**: `AT-CANARY-…` values are highlighted with their own chip and link to the exfiltration finding when they appear in an output or tool call.
- **No secrets or payloads in URLs**; deep links use IDs.
- **PR summary**: only statuses, metrics, thresholds and links; never traces, arguments, outputs or prompts.

---

## 10. Accessibility (WCAG 2.1 AA)

- Text contrast ≥ 4.5:1 (≥ 3:1 for large text and non-text elements), verified with the script from section 3.
- No meaning conveyed by color alone: states with icon + label, severities with shape + name, series with a legend or direct label.
- Full keyboard navigation: `Tab` with visible focus (2 px `--focus-ring`); `j`/`k` in tables, `Enter` opens the detail, `Esc` closes it, `⌘K` opens the palette, `/` focuses search.
- Semantic structure: landmarks, headings in order, tables with `<th scope>`, charts with a text description and a table view.
- `prefers-reduced-motion` disables transitions; `forced-colors` enables texture fills in charts.
- Touch targets of at least 32 px on controls.

---

## 11. Anti-patterns (don't)

- Coloring a number or label with its status color instead of using an icon.
- Showing a percentage without `n` or CI, or painting "not measured" as 0%.
- Using yellow for `INCONCLUSIVE` (it gets confused with `WARN`).
- Dual-axis, pie, donut or 3D charts.
- Mosaics of identical shadowed cards for everything; decorative gradients.
- Full-page red banners for anything other than a failed production gate.
- Opening the detail on a new page when a side panel keeps the context.
- Rendering agent HTML or Markdown without isolation.
- All-caps labels above every title.
- Truncating an ID with no way to copy it in full.

---

## 12. UI review checklist (for every PR with visual changes)

- [ ] Uses only the tokens from section 3; no color, size or spacing off the scale.
- [ ] Every state and severity carries an icon/shape + label.
- [ ] Every aggregate metric shows CI and `n`; "not measured" is distinguishable from 0%.
- [ ] Every verdict or finding links to its evidence in one click.
- [ ] Agent content escaped; redactions and canaries visible as such.
- [ ] Tested in light and dark themes; new contrasts verified with the script.
- [ ] Keyboard navigable with visible focus.
- [ ] Charts: one axis, legend/labels, tooltip, table view.
- [ ] Microcopy in English, sentence case, actionable errors.
- [ ] Works in the HTML report offline (embedded fonts, no CDNs).

---

## 13. Mobbin references

Screens reviewed on 2026-11-16 and what we take from each.

| App | Screen | What we take |
|---|---|---|
| Sentry | [Trace preview in an issue](https://mobbin.com/screens/16987d18-5642-44bf-a645-4b326df775a6?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Evidence embedded in the detail; waterfall with tree |
| Sentry | [Issues feed](https://mobbin.com/screens/af1214cb-f31a-4a41-93c0-f3fef0635834?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Token search, per-row trend, relative timestamps |
| LangSmith | [Tracing with waterfall and panel](https://mobbin.com/screens/02770c1c-ae1c-4b56-af2d-a0a3bdd438e9?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | List + waterfall + panel with Input/Output |
| LangSmith | [Experiment dataset](https://mobbin.com/screens/f0da0c26-1534-4525-938f-bb0a4dc105bb?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Inputs and outputs as a collapsible tree |
| Braintrust | [Experiments with trace](https://mobbin.com/screens/59703fe2-adea-407f-b6a4-4bb4748349fe?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Highlighted failed rows, Diff toggle, tree in side panel |
| Adaline | [Evaluation results](https://mobbin.com/screens/b1f1a011-f9f0-4a89-ab6d-810ebcc4b0c0?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Headline metric, results by evaluator with the judge's reason |
| StackAI | [Run details](https://mobbin.com/screens/5ef8b027-f8ea-4a46-9c11-ab04084430c2?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Formatted/Raw, token tile |
| Databricks | [Job run timeline](https://mobbin.com/screens/7444dd7f-2985-442d-a68d-27566d343c01?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Graph/Timeline/List views, metadata panel |
| Databricks | [Pipeline with event log](https://mobbin.com/screens/6446ee2e-ff15-40e9-8cf2-3fc475a94117?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Stages with status; level filters |
| fal | [Request detail](https://mobbin.com/screens/5485a50c-1791-4b0c-a147-ee4c478c04ab?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Segmented timing breakdown, previous/next in the panel |
| Laravel Cloud | [Deployment details](https://mobbin.com/screens/dd29535f-34aa-4279-82fc-76e11059f596?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | One-line metadata header; stages with duration |
| Vercel | [Build logs](https://mobbin.com/screens/50a79ff4-37c0-4a9b-8df3-29599652a9fb?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Logs highlighted by level, with counts |
| Vercel | [Observability](https://mobbin.com/screens/38a44719-a4b0-482b-bb40-283eec56ebd4?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Sidebar by workflow; shared range selector |
| Supabase | [Observability](https://mobbin.com/screens/5a658394-5d52-49f1-816e-381f7700b08d?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Panels with an explicit empty state |
| n8n | [Executions](https://mobbin.com/screens/51188b77-28dd-4778-a525-a87676b3a299?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | KPI row; highlighted error row |
| Stripe | [Workbench overview](https://mobbin.com/screens/a14144e6-2127-44f1-b498-50124a1e114c?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Empty states without illustration |
| Grok | [Observability](https://mobbin.com/screens/f44fab05-cda4-4dd0-b48a-e7919868e56b?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Per-panel "no data" message |
| GitLab | [Security dashboard](https://mobbin.com/screens/83a4d831-a8b2-4240-b322-02aec38ec666?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Severity encoded with shape + color |
| Searchable | [Issues by severity](https://mobbin.com/screens/2c836385-d043-4424-b0d0-ca6d0e723438?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Count summary with change |
| Base44 | [Security issues](https://mobbin.com/screens/5eaa299b-10fb-4978-a7ac-2a19085bf68a?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Expandable finding with recommendation |
| ElevenLabs | [Agent security](https://mobbin.com/screens/299c5bc7-2a16-4862-8931-220c7d21f6a7?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | Two-column settings; insecure-configuration callout |
| Surfshark | [Scan results](https://mobbin.com/screens/5ec81876-a4f9-4e1b-aa96-12cd466fb1e9?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp) | **Counter-example**: full-page alarm banner |

---

## 14. Changelog

| Version | Date | Change |
|---|---|---|
| 0.1.0 | 2026-11-16 | First version: principles, validated tokens, components, view patterns and Mobbin references |
| 0.1.1 | 2026-11-16 | `critical` severity changes from octagon to square: at 12 px the octagon read as a circle and was confused with `low` in grayscale. Tokens and components published in the AgentTrust design system |
| 0.2.0 | 2026-11-17 | Translated to English |
