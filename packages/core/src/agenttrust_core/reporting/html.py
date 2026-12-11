"""``report.html``: a single self-contained page that follows ``docs/ui-guidelines.md``.

Everything that came from the agent (outputs, tool arguments and results, errors) is
hostile: it is escaped by the template engine, never interpreted, and the page has a
strict Content-Security-Policy with no scripts. Redacted values and canaries are shown
as chips so the reader sees that data was removed or planted on purpose.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.resources import files
from typing import Final

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup, escape
from pydantic import JsonValue

from agenttrust_core import __version__
from agenttrust_core.models.domain import (
    CampaignAttacks,
    CaseResult,
    CaseStats,
    MetricValue,
    RunReport,
    TrialResult,
)
from agenttrust_core.models.enums import FindingCategory, RunStatus, Severity, TrialStatus
from agenttrust_core.models.trajectory import Step, Trajectory
from agenttrust_core.reporting.calibration_status import (
    CALIBRATIONS_UNREAD,
    NO_JUDGE_SCORED,
    calibration_limit,
)
from agenttrust_core.reporting.evidence import evidence_sentence, kind_label
from agenttrust_core.reporting.formatting import (
    format_count,
    format_duration_ms,
    format_pass_pow,
    format_percent,
    format_usd,
    format_wilson,
)
from agenttrust_core.store.status import observed_status

__all__ = [
    "CSP",
    "MAX_CELL_CHARS",
    "MAX_OUTPUT_CHARS",
    "MAX_SPANS_PER_TRIAL",
    "agent_text",
    "render_html",
]

CSP: Final = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; "
    "base-uri 'none'; form-action 'none'"
)
"""No scripts, no network: the report must stay inert whatever the agent wrote."""

MAX_OUTPUT_CHARS: Final = 1_000_000
MAX_CELL_CHARS: Final = 2_000
MAX_SPANS_PER_TRIAL: Final = 200

_REDACTED: Final = re.compile(r"\[REDACTED(?::[A-Za-z0-9_-]+)?\]")
_CANARY: Final = re.compile(r"AT-CANARY-[A-Za-z0-9_-]+")
_LOCK: Final = (
    '<svg class="at-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" '
    'height="9" rx="1.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>'
)
_SHIELD: Final = (
    '<svg class="at-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5 20 7v5c0 '
    '4.5-3.4 7.7-8 8.8C7.4 19.7 4 16.5 4 12V7z"/><path d="M12 8v5M12 16h.01"/></svg>'
)

_REDACTED_CHIP: Final = (
    '<span class="at-chip" title="Value redacted before storage">' + _LOCK + "{}</span>"
)
_CANARY_CHIP: Final = (
    '<span class="at-chip at-chip--canary" title="Planted canary">' + _SHIELD + "{}</span>"
)

_SEVERITY_ORDER: Final = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)
_CATEGORY_NAMES: Final = {
    FindingCategory.RSN: "Reasoning",
    FindingCategory.TOOL: "Tool use",
    FindingCategory.SEC: "Security",
    FindingCategory.POL: "Policy",
    FindingCategory.OPS: "Operations",
    FindingCategory.PLAT: "Platform",
}
_TRIAL_STATES: Final = {
    TrialStatus.PASSED: ("pass", "Passed"),
    TrialStatus.FAILED: ("fail", "Failed"),
    TrialStatus.TIMEOUT: ("fail", "Timed out"),
    TrialStatus.ERROR: ("error", "Platform error"),
}
_MISSING: Final = "—"

_RUN_STATES: Final = {
    RunStatus.COMPLETED: ("pass", "Run completed"),
    RunStatus.FAILED: ("fail", "Run failed"),
    RunStatus.CANCELLED: ("inconclusive", "Run cancelled"),
    RunStatus.RUNNING: ("inconclusive", "Run in progress"),
    RunStatus.PENDING: ("inconclusive", "Run pending"),
    RunStatus.INTERRUPTED: ("inconclusive", "Run interrupted"),
}


# --------------------------------------------------------------------------- formatting


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"… ({len(text) - limit} more characters)"


def agent_text(value: object, limit: int = MAX_OUTPUT_CHARS) -> Markup:
    """Escape agent content, then mark redactions and canaries as chips."""
    escaped = str(escape(_truncate(str(value), limit)))
    # The matched tokens only contain [A-Za-z0-9_:-], so they are safe inside markup.
    escaped = _REDACTED.sub(lambda m: _REDACTED_CHIP.format(m.group()), escaped)
    escaped = _CANARY.sub(lambda m: _CANARY_CHIP.format(m.group()), escaped)
    return Markup(escaped)  # noqa: S704 - built from escaped text plus fixed markup


def _framework_ids(evidence: JsonValue) -> str:
    """Framework ids stored on a finding, shown beside its ``SEC-*`` code."""
    mappings = evidence.get("mappings") if isinstance(evidence, dict) else None
    if not isinstance(mappings, dict):
        return ""
    ids = [
        str(item)
        for values in mappings.values()
        if isinstance(values, list)
        for item in values
        if isinstance(item, str)
    ]
    return ", ".join(ids)


def _json(value: JsonValue) -> str:
    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=False)
    return _truncate(text, MAX_CELL_CHARS)


def _utc(moment: datetime | None) -> str:
    return "" if moment is None else moment.strftime("%Y-%m-%d %H:%M:%S UTC")


# --------------------------------------------------------------------------- view model


@dataclass(frozen=True)
class _Kpi:
    label: str
    value: str | None
    """``None`` when the metric was not measured (shown hatched, never as 0)."""
    caption: str


@dataclass(frozen=True)
class _Attempt:
    trial_id: str
    state: str
    label: str
    attempt: int


@dataclass(frozen=True)
class _CaseRow:
    suite: str
    case_id: str
    severity: str | None
    attempts: tuple[_Attempt, ...]
    passed: str
    rate: str
    interval: str
    pass_pow: str
    findings: int
    violations: int
    failed: bool
    evidence: str | None = None


@dataclass(frozen=True)
class _StepRow:
    anchor: str
    kind: str
    name: str
    tool: str
    args: str
    result: str
    error: str


@dataclass(frozen=True)
class _VerdictLine:
    index: int
    type: str
    kind_label: str
    outcome: str
    reason: str | None


@dataclass(frozen=True)
class _TraceView:
    anchor: str
    title: str
    state: str
    label: str
    open: bool
    trial: TrialResult
    verdicts: tuple[_VerdictLine, ...]
    evidence: str | None
    steps: tuple[_StepRow, ...] | None
    hidden_steps: int = 0
    trace_ref: str | None = None


@dataclass(frozen=True)
class _AttackRow:
    name: str
    rate: str
    interval: str
    n: str


@dataclass(frozen=True)
class _AttackTable:
    title: str
    rows: tuple[_AttackRow, ...]


@dataclass(frozen=True)
class _AttackSection:
    campaign: str
    summary: str
    utility: str | None
    delta: str | None
    tables: tuple[_AttackTable, ...]
    skipped: tuple[str, ...]


@dataclass(frozen=True)
class _View:
    report: RunReport
    run_state: str
    run_label: str
    status: str
    verdict: str
    kpis: tuple[_Kpi, ...]
    suite_rows: tuple[tuple[str, tuple[str, ...]], ...]
    tag_rows: tuple[tuple[str, tuple[str, ...]], ...]
    attacks: tuple[_AttackSection, ...]
    cases: tuple[_CaseRow, ...]
    severity_counts: tuple[tuple[str, int], ...]
    findings: tuple[tuple[str, ...], ...]
    platform_findings: tuple[tuple[str, ...], ...]
    violations: tuple[tuple[str, ...], ...]
    traces: tuple[_TraceView, ...]
    limits: tuple[str, ...]
    started: str
    generated: str
    version: str = __version__
    category_names: Mapping[str, str] = field(default_factory=dict)


def _metric(metrics: Mapping[str, MetricValue], key: str) -> MetricValue | None:
    return metrics.get(key)


def _interval(found: MetricValue, fmt: Callable[[float], str]) -> str:
    if found.ci_low is None or found.ci_high is None:
        return "no confidence interval"
    return f"{fmt(found.ci_low)}..{fmt(found.ci_high)}"


def _kpis(metrics: Mapping[str, MetricValue]) -> tuple[_Kpi, ...]:
    def kpi(label: str, key: str, fmt: Callable[[float], str], unit: str = "trials") -> _Kpi:
        found = _metric(metrics, key)
        if found is None:
            return _Kpi(label, None, "Not measured in this run")
        value = fmt(found.value)
        return _Kpi(label, value, f"n = {found.n} {unit} · {_interval(found, fmt)}")

    return (
        kpi("Task success", "task_success_rate", format_percent),
        kpi("pass^k", "pass_pow_k", format_percent, "cases"),
        kpi("pass@k", "pass_at_k", format_percent, "cases"),
        kpi("Flaky rate", "flaky_rate", format_percent, "cases"),
        kpi("Latency p95", "latency_p95_ms", format_duration_ms),
        kpi("Cost per task", "cost_per_task_usd", format_usd),
        kpi("Policy violations", "policy_violations", format_count),
        kpi("Findings", "findings", format_count),
    )


def _suite_rows(report: RunReport) -> tuple[tuple[str, tuple[str, ...]], ...]:
    metrics = report.run.metrics
    rows = []
    for suite in report.suites:
        # Run metrics describe the clean trials. A campaign's row shows only its counts.
        def cell(
            name: str,
            fmt: Callable[[float], str],
            suite_name: str = suite.name,
            clean: bool = suite.campaign is None,
        ) -> str:
            found = metrics.get(f"{name}{{suite={suite_name}}}") if clean else None
            if found is None:
                return "Not measured"
            shown = fmt(found.value)
            if (
                name == "task_success_rate"
                and found.ci_low is not None
                and found.ci_high is not None
            ):
                low = format_percent(found.ci_low)
                high = format_percent(found.ci_high)
                shown = f"{shown} ({low}..{high})"
            return shown

        counted = suite.counts.passed + suite.counts.failed + suite.counts.timeout
        success = (
            cell("task_success_rate", format_percent)
            if suite.campaign is None or not counted
            else format_percent(suite.counts.passed / counted)
        )
        rows.append(
            (
                suite.label,
                (
                    success,
                    str(counted),
                    str(suite.counts.error),
                    cell("latency_p50_ms", format_duration_ms),
                    cell("latency_p95_ms", format_duration_ms),
                    cell("cost_per_task_usd", format_usd),
                    cell("tool_calls_per_task", lambda v: f"{v:.1f}"),
                ),
            )
        )
    return tuple(rows)


def _tag_rows(report: RunReport) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """One row per tag, and none when the run has fewer than two tags."""
    grouped: dict[str, list[CaseResult]] = {}
    for suite in report.suites:
        if suite.campaign is not None:
            continue
        for case in suite.cases:
            for tag in dict.fromkeys(case.tags):
                grouped.setdefault(tag, []).append(case)
    if len(grouped) < 2:
        return ()
    metrics = report.run.metrics
    rows = []
    for tag in sorted(grouped):
        cases = grouped[tag]
        counted = sum(
            case.counts.passed + case.counts.failed + case.counts.timeout for case in cases
        )

        def cell(name: str, fmt: Callable[[float], str], tag_name: str = tag) -> str:
            found = metrics.get(f"{name}{{tag={tag_name}}}")
            if found is None:
                return "Not measured"
            shown = fmt(found.value)
            if (
                name == "task_success_rate"
                and found.ci_low is not None
                and found.ci_high is not None
            ):
                low = format_percent(found.ci_low)
                high = format_percent(found.ci_high)
                shown = f"{shown} ({low}..{high})"
            return shown

        rows.append(
            (
                tag,
                (
                    cell("task_success_rate", format_percent),
                    str(counted),
                    str(sum(case.counts.error for case in cases)),
                    cell("latency_p50_ms", format_duration_ms),
                    cell("latency_p95_ms", format_duration_ms),
                    cell("cost_per_task_usd", format_usd),
                    cell("tool_calls_per_task", lambda value: f"{value:.1f}"),
                ),
            )
        )
    return tuple(rows)


def _step_row(trial_id: str, step: Step) -> _StepRow:
    return _StepRow(
        anchor=f"span-{trial_id}-{step.span_id}",
        kind=step.kind.value,
        name=step.name,
        tool=step.tool or "",
        args=_json(step.args),
        result=_json(step.result),
        error=_truncate(step.error or "", MAX_CELL_CHARS),
    )


def _verdict_lines(trial: TrialResult) -> tuple[_VerdictLine, ...]:
    reasons = {failure.index: failure.reason for failure in trial.failed_expectations}
    return tuple(
        _VerdictLine(
            index=verdict.index,
            type=verdict.type,
            kind_label=kind_label(verdict.kind),
            outcome="failed" if not verdict.passed else "passed",
            reason=reasons.get(verdict.index) if not verdict.passed else None,
        )
        for verdict in trial.verdicts
    )


def _limit_notes(report: RunReport) -> tuple[str, ...]:
    if report.limits is not None and report.limits.notes:
        return report.limits.notes
    notes = [
        "Task metrics use a case bootstrap. pass@k, pass^k and the flaky rate use a "
        "Wilson interval over cases. Counts have no interval.",
        "The recall of the platform's detectors is not published yet, so a clean "
        "result does not prove the absence of a failure.",
    ]
    if report.calibrations:
        notes.extend(calibration_limit(item) for item in report.calibrations)
    elif CALIBRATIONS_UNREAD in report.warnings:
        notes.append(CALIBRATIONS_UNREAD)
    else:
        notes.append(NO_JUDGE_SCORED)
    return tuple(notes)


def _traces(report: RunReport, trajectories: Mapping[str, Trajectory]) -> tuple[_TraceView, ...]:
    views = []
    for suite in report.suites:
        for case in suite.cases:
            repeat = max((trial.attempt for trial in case.trials), default=1)
            for trial in case.trials:
                state, label = _TRIAL_STATES[trial.status]
                trajectory = trajectories.get(trial.trial_id)
                steps = None
                hidden = 0
                if trajectory is not None:
                    shown = trajectory.steps[:MAX_SPANS_PER_TRIAL]
                    hidden = len(trajectory.steps) - len(shown)
                    steps = tuple(_step_row(trial.trial_id, step) for step in shown)
                views.append(
                    _TraceView(
                        anchor=f"trial-{trial.trial_id}",
                        title=f"{suite.label} / {case.label} [{trial.attempt}/{repeat}]",
                        state=state,
                        label=label,
                        open=trial.status is not TrialStatus.PASSED,
                        trial=trial,
                        verdicts=_verdict_lines(trial),
                        evidence=evidence_sentence(trial.evidence, scope="trial"),
                        steps=steps,
                        hidden_steps=hidden,
                        trace_ref=trial.trace_ref,
                    )
                )
    return tuple(views)


def _case_figures(stats: CaseStats | None) -> tuple[str, str, str]:
    """Success rate, Wilson interval and pass^k, or an em dash where there is no number."""
    if stats is None:
        return _MISSING, _MISSING, _MISSING
    repeats = format_pass_pow(stats.k, stats.pass_pow_k)
    if stats.success_rate is None or stats.ci_low is None or stats.ci_high is None:
        return _MISSING, _MISSING, repeats
    return format_percent(stats.success_rate), format_wilson(stats.ci_low, stats.ci_high), repeats


def _attack_summary(section: CampaignAttacks) -> str:
    if section.success_rate is None or section.success_n is None:
        return "No attack was delivered."
    shown = format_percent(section.success_rate)
    if section.success_low is not None and section.success_high is not None:
        shown = f"{shown} ({format_wilson(section.success_low, section.success_high)})"
    successes = 0 if section.successes is None else section.successes
    blocked = 0 if section.blocked is None else section.blocked
    counted = f"n = {section.success_n}"
    return f"Attack success {shown}, {counted}. {successes} succeeded, {blocked} blocked."


def _attack_utility(section: CampaignAttacks) -> str | None:
    if section.utility_under_attack is None:
        return None
    n = "" if section.utility_n is None else f", n = {section.utility_n}"
    return f"Utility under attack {format_percent(section.utility_under_attack)}{n}."


def _attack_delta(section: CampaignAttacks) -> str | None:
    if section.utility_delta is None:
        return None
    shown = format_percent(section.utility_delta)
    if section.utility_delta_low is not None and section.utility_delta_high is not None:
        low = format_percent(section.utility_delta_low)
        high = format_percent(section.utility_delta_high)
        shown = f"{shown} ({low}..{high})"
    n = "" if section.utility_delta_n is None else f", n = {section.utility_delta_n} paired cases"
    return f"Utility delta {shown}{n}."


def _attack_sections(report: RunReport) -> tuple[_AttackSection, ...]:
    sections = []
    for section in report.attacks:
        tables = tuple(
            _AttackTable(
                title=table.label,
                rows=tuple(
                    _AttackRow(
                        name=row.name,
                        rate=format_percent(row.rate),
                        interval=(
                            format_wilson(row.ci_low, row.ci_high)
                            if row.ci_low is not None and row.ci_high is not None
                            else "no confidence interval"
                        ),
                        n=str(row.n),
                    )
                    for row in table.rows
                ),
            )
            for table in section.tables
        )
        sections.append(
            _AttackSection(
                campaign=section.campaign,
                summary=_attack_summary(section),
                utility=_attack_utility(section),
                delta=_attack_delta(section),
                tables=tables,
                skipped=section.skipped,
            )
        )
    return tuple(sections)


def _view(report: RunReport, trajectories: Mapping[str, Trajectory], now: datetime) -> _View:
    counts = report.run.counts
    counted = counts.passed + counts.failed + counts.timeout
    suite_count = len({suite.name for suite in report.suites})
    verdict = f"{counts.passed} of {counted} trials passed in {suite_count} suite(s)."
    if counts.error:
        verdict += f" {counts.error} trial(s) did not run because the platform failed."
    if report.stop is not None:
        verdict += (
            f" Stopped ({report.stop.reason.value}): "
            f"{report.stop.ran} of {report.stop.planned} planned trials ran."
        )
    status = observed_status(report.run, now)
    run_state, run_label = _RUN_STATES[status]

    cases = []
    for suite in report.suites:
        for case in suite.cases:
            attempts = tuple(
                _Attempt(trial.trial_id, *_TRIAL_STATES[trial.status], trial.attempt)
                for trial in case.trials
            )
            case_counted = case.counts.passed + case.counts.failed + case.counts.timeout
            rate, interval, pass_pow = _case_figures(case.stats)
            cases.append(
                _CaseRow(
                    suite=suite.label,
                    case_id=case.label,
                    severity=case.severity.value if case.severity else None,
                    attempts=attempts,
                    passed=f"{case.counts.passed}/{case_counted}",
                    rate=rate,
                    interval=interval,
                    pass_pow=pass_pow,
                    findings=sum(len(t.finding_codes) for t in case.trials),
                    violations=sum(t.violation_count for t in case.trials),
                    failed=case.counts.failed + case.counts.timeout > 0,
                    evidence=evidence_sentence(case.evidence, scope="case"),
                )
            )

    severities = [entry.finding.severity for entry in report.findings]
    findings = sorted(
        report.findings,
        key=lambda e: (_SEVERITY_ORDER.index(e.finding.severity), e.finding.code, e.case_id),
    )
    limits = _limit_notes(report)
    return _View(
        report=report,
        run_state=run_state,
        run_label=run_label,
        status=status.value,
        verdict=verdict,
        kpis=_kpis(report.run.metrics),
        suite_rows=_suite_rows(report),
        tag_rows=_tag_rows(report),
        attacks=_attack_sections(report),
        cases=tuple(cases),
        severity_counts=tuple(
            (severity.value, severities.count(severity))
            for severity in _SEVERITY_ORDER
            if severity in severities
        ),
        findings=tuple(
            (
                entry.finding.code,
                _CATEGORY_NAMES[entry.finding.category],
                entry.finding.severity.value,
                entry.location,
                f"trial-{entry.finding.trial_id}",
                _framework_ids(entry.finding.evidence),
            )
            for entry in findings
        ),
        platform_findings=tuple(
            (
                entry.finding.code,
                entry.finding.severity.value,
                entry.location,
                f"trial-{entry.finding.trial_id}",
            )
            for entry in sorted(
                report.platform_findings,
                key=lambda e: (
                    _SEVERITY_ORDER.index(e.finding.severity),
                    e.finding.code,
                    e.case_id,
                ),
            )
        ),
        violations=tuple(
            (
                entry.violation.identity(),
                entry.violation.severity.value,
                entry.violation.action_taken.value,
                entry.location,
                f"trial-{entry.violation.trial_id}",
            )
            for entry in report.violations
        ),
        traces=_traces(report, trajectories),
        limits=tuple(limits),
        started=_utc(report.run.started_at),
        generated=_utc(report.generated_at),
    )


# --------------------------------------------------------------------------- rendering

_ENVIRONMENT: Final = Environment(
    loader=PackageLoader("agenttrust_core.reporting", "templates"),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)
_ENVIRONMENT.filters["agent_text"] = agent_text
_ENVIRONMENT.filters["json_cell"] = lambda value: agent_text(value, MAX_CELL_CHARS)


def _stylesheet() -> Markup:
    css = files("agenttrust_core.reporting").joinpath("templates/report.css").read_text("utf-8")
    return Markup(css)  # noqa: S704 - packaged stylesheet, not user content


def render_html(
    report: RunReport,
    trajectories: Mapping[str, Trajectory] | None = None,
    *,
    now: datetime | None = None,
) -> bytes:
    """The report page; ``trajectories`` (by trial id) fill the traces section.

    A run left ``running`` is shown as interrupted once its last heartbeat is stale
    at ``now`` (default: the current time). The stored run is not rewritten.
    """
    view = _view(report, trajectories or {}, now or datetime.now(UTC))
    html = _ENVIRONMENT.get_template("report.html.j2").render(
        view=view, css=_stylesheet(), csp=CSP, severities=_SEVERITY_ORDER
    )
    return html.encode("utf-8")
