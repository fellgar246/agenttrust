"""The run summary printed in the terminal at the end of ``agenttrust run``."""

from __future__ import annotations

from collections import Counter
from typing import Final

from rich.console import Console
from rich.text import Text

from agenttrust_cli.messages import text
from agenttrust_core.models.domain import MetricValue, RunReport
from agenttrust_core.models.enums import RunStatus, Severity
from agenttrust_core.reporting.formatting import format_duration_ms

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
    if counts.error:
        line.append(text("run.summary.errors", count=counts.error))
    return line


def _percent(metric: MetricValue) -> str:
    return f"{metric.value * 100:.0f}%"


def _attacks(report: RunReport) -> str | None:
    metrics = report.run.metrics
    rate = metrics.get("attack_success_rate")
    successes = metrics.get("attack_successes")
    if rate is None or successes is None or rate.n is None:
        return None
    blocked = metrics.get("attack_blocked")
    blocked_count = 0 if blocked is None else int(blocked.value)
    return text(
        "run.summary.attacks",
        successes=int(successes.value),
        delivered=rate.n,
        rate=_percent(rate),
        blocked=blocked_count,
    )


def render_summary(report: RunReport, console: Console, *, report_path: str | None = None) -> None:
    """Verdict, results per suite, findings and the path of the HTML report."""
    console.print(_headline(report))
    for suite in report.suites:
        counted = suite.counts.passed + suite.counts.failed + suite.counts.timeout
        line = text(
            "run.summary.suite", suite=suite.label, passed=suite.counts.passed, counted=counted
        )
        # Run metrics describe the clean trials; a campaign's line shows only its counts.
        key = f"latency_p95_ms{{suite={suite.name}}}"
        latency = report.run.metrics.get(key) if suite.campaign is None else None
        if latency is not None:
            line += text("run.summary.latency", latency=format_duration_ms(latency.value))
        console.print(Text(line))
    severities = Counter(entry.finding.severity for entry in report.findings)
    findings = text(
        "run.summary.findings", findings=len(report.findings), violations=len(report.violations)
    )
    if severities:
        breakdown = ", ".join(
            f"{severities[severity]} {severity.value}"
            for severity in _SEVERITY_ORDER
            if severities[severity]
        )
        findings += text("run.summary.severity", breakdown=breakdown)
    console.print(Text(findings))
    attacks = _attacks(report)
    if attacks is not None:
        console.print(Text(attacks))
    utility = report.run.metrics.get("utility_under_attack")
    if utility is not None:
        console.print(Text(text("run.summary.utility", utility=_percent(utility))))
    for warning in report.warnings:
        console.print(Text(text("run.summary.warning", message=warning), style="yellow"))
    if report_path is not None:
        console.print(Text(text("run.summary.report", path=report_path), style="cyan"))
