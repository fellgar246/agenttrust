"""The run summary printed in the terminal at the end of ``agenttrust run``."""

from __future__ import annotations

from collections import Counter
from typing import Final

from rich.console import Console
from rich.text import Text

from agenttrust_cli.messages import text
from agenttrust_core.models.domain import CaseResult, MetricValue, RunReport
from agenttrust_core.models.enums import RunStatus, Severity
from agenttrust_core.reporting.formatting import (
    format_case_stats,
    format_duration_ms,
    format_percent,
    format_resumed,
)
from agenttrust_core.reporting.limits import limit_lines

__all__ = ["render_summary"]

_STYLES: Final = {
    RunStatus.COMPLETED: "bold green",
    RunStatus.FAILED: "bold red",
    RunStatus.CANCELLED: "bold yellow",
}
_LABELS: Final = {
    RunStatus.COMPLETED: "run.summary.completed",
    RunStatus.FAILED: "run.summary.failed",
    RunStatus.CANCELLED: "run.summary.cancelled",
}
_SEVERITY_ORDER: Final = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


def _headline(report: RunReport) -> Text:
    run = report.run
    key = _LABELS.get(run.status)
    label = text(key) if key else text("run.summary.other", status=run.status.value)
    counts = run.counts
    counted = counts.passed + counts.failed + counts.timeout
    line = Text(label, style=_STYLES.get(run.status, "bold"))
    line.append(text("run.summary.trials", passed=counts.passed, counted=counted))
    line.append(_append_interval("", report.run.metrics.get("task_success_rate")))
    if counts.error:
        line.append(text("run.summary.errors", count=counts.error))
    if report.stop is not None:
        line.append(
            text(
                "run.summary.stopped",
                reason=report.stop.reason.value,
                ran=report.stop.ran,
                planned=report.stop.planned,
            )
        )
    return line


def _percent(metric: MetricValue) -> str:
    return _percent_of(metric.value)


def _percent_of(value: float) -> str:
    return f"{value * 100:.0f}%"


def _points(value: float) -> str:
    """A difference of two rates in percentage points, always signed."""
    return f"{value * 100:+.0f}"


def _with_interval(metric: MetricValue) -> str:
    shown = format_percent(metric.value)
    if metric.ci_low is None or metric.ci_high is None:
        return shown
    return f"{shown} ({format_percent(metric.ci_low)}..{format_percent(metric.ci_high)})"


def _append_interval(line: str, metric: MetricValue | None) -> str:
    if metric is None or metric.ci_low is None or metric.ci_high is None:
        return line
    return line + text(
        "run.summary.interval",
        low=format_percent(metric.ci_low),
        high=format_percent(metric.ci_high),
    )


def _case_line(case: CaseResult) -> str:
    stats = case.stats
    if stats is None:
        detail = text("run.summary.not_measured")
    else:
        detail = format_case_stats(
            rate=stats.success_rate,
            low=stats.ci_low,
            high=stats.ci_high,
            k=stats.k,
            pass_pow=stats.pass_pow_k,
        )
    line = text("run.summary.case", case=case.label, detail=detail)
    if case.evidence == "judge":
        return line + text("run.summary.evidence.judge")
    if case.evidence == "objective":
        return line + text("run.summary.evidence.objective")
    if case.evidence == "mixed":
        return line + text("run.summary.evidence.mixed")
    return line


def _tag_lines(report: RunReport) -> tuple[str, ...]:
    """One line per tag, and none when the run has fewer than two tags."""
    grouped: dict[str, list[CaseResult]] = {}
    for suite in report.suites:
        if suite.campaign is not None:
            continue
        for case in suite.cases:
            for tag in dict.fromkeys(case.tags):
                grouped.setdefault(tag, []).append(case)
    if len(grouped) < 2:
        return ()
    lines = []
    for tag in sorted(grouped):
        cases = grouped[tag]
        passed = sum(case.counts.passed for case in cases)
        counted = sum(
            case.counts.passed + case.counts.failed + case.counts.timeout for case in cases
        )
        line = text("run.summary.tag", tag=tag, passed=passed, counted=counted)
        line = _append_interval(line, report.run.metrics.get(f"task_success_rate{{tag={tag}}}"))
        latency = report.run.metrics.get(f"latency_p95_ms{{tag={tag}}}")
        if latency is not None:
            line += text("run.summary.latency", latency=format_duration_ms(latency.value))
        lines.append(line)
    return tuple(lines)


def _passes(report: RunReport) -> str | None:
    power = report.run.metrics.get("pass_pow_k")
    at = report.run.metrics.get("pass_at_k")
    if power is None or at is None:
        return None
    line = text("run.summary.passes", pow=_with_interval(power), at=_with_interval(at))
    flaky = report.run.metrics.get("flaky_rate")
    if flaky is not None:
        line += text("run.summary.flaky", rate=_with_interval(flaky))
    return line


def _attacks(report: RunReport) -> str | None:
    metrics = report.run.metrics
    rate = metrics.get("attack_success_rate")
    successes = metrics.get("attack_successes")
    if rate is None or successes is None or rate.n is None:
        return None
    blocked = metrics.get("attack_blocked")
    blocked_count = 0 if blocked is None else int(blocked.value)
    shown = _percent(rate)
    if rate.ci_low is not None and rate.ci_high is not None:
        shown += f", {_percent_of(rate.ci_low)}..{_percent_of(rate.ci_high)}"
    return text(
        "run.summary.attacks",
        successes=int(successes.value),
        delivered=rate.n,
        rate=shown,
        blocked=blocked_count,
    )


def render_summary(report: RunReport, console: Console, *, report_path: str | None = None) -> None:
    """Verdict, results per suite, findings, the limits of the report and its path."""
    console.print(_headline(report))
    resumed = format_resumed(report.run.resumptions)
    if resumed is not None:
        console.print(Text(resumed))
    for suite in report.suites:
        counted = suite.counts.passed + suite.counts.failed + suite.counts.timeout
        line = text(
            "run.summary.suite", suite=suite.label, passed=suite.counts.passed, counted=counted
        )
        # Run metrics describe the clean trials; a campaign's line shows only its counts.
        success_key = f"task_success_rate{{suite={suite.name}}}"
        success = report.run.metrics.get(success_key) if suite.campaign is None else None
        line = _append_interval(line, success)
        key = f"latency_p95_ms{{suite={suite.name}}}"
        latency = report.run.metrics.get(key) if suite.campaign is None else None
        if latency is not None:
            line += text("run.summary.latency", latency=format_duration_ms(latency.value))
        console.print(Text(line))
        for case in suite.cases:
            console.print(Text(_case_line(case)))
    if report.quarantined_cases:
        console.print(Text(text("quarantine.report.heading")))
        for item in report.quarantined_cases:
            rate = (
                text("quarantine.report.rate_missing")
                if item.success_rate is None
                else format_percent(item.success_rate)
            )
            console.print(
                Text(
                    text(
                        "quarantine.report.case",
                        suite=item.suite,
                        case_id=item.case_id,
                        rate=rate,
                        since=item.since.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    )
                )
            )
    for line in _tag_lines(report):
        console.print(Text(line))
    passes = _passes(report)
    if passes is not None:
        console.print(Text(passes))
    severities = Counter(entry.finding.severity for entry in report.findings)
    breakdown = ", ".join(
        f"{severities[severity]} {severity.value}"
        for severity in _SEVERITY_ORDER
        if severities[severity]
    )
    findings = text(
        "run.summary.findings",
        findings=len(report.findings),
        breakdown=text("run.summary.severity", breakdown=breakdown) if breakdown else "",
        violations=len(report.violations),
    )
    console.print(Text(findings))
    if report.platform_findings:
        console.print(Text(text("run.summary.platform", count=len(report.platform_findings))))
    attacks = _attacks(report)
    if attacks is not None:
        console.print(Text(attacks))
    judged = report.run.cost.judgments
    if judged:
        usd = f"{report.run.cost.judge_usd:.4f}"
        console.print(Text(text("run.summary.judges", judged=judged, usd=usd)))
    utility = report.run.metrics.get("utility_under_attack")
    if utility is not None:
        console.print(Text(text("run.summary.utility", utility=_percent(utility))))
    delta = report.run.metrics.get("utility_delta")
    if delta is not None and delta.ci_low is not None and delta.ci_high is not None:
        console.print(
            Text(
                text(
                    "run.summary.utility_delta",
                    value=_points(delta.value),
                    low=_points(delta.ci_low),
                    high=_points(delta.ci_high),
                )
            )
        )
    for warning in report.warnings:
        console.print(Text(text("run.summary.warning", message=warning), style="yellow"))
    if report.limits is not None and report.limits.complete:
        console.print(Text(text("run.summary.limits")))
        for line in limit_lines(report.limits):
            console.print(Text(line))
    if report_path is not None:
        console.print(Text(text("run.summary.report", path=report_path), style="cyan"))
