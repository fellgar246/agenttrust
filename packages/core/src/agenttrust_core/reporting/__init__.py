"""Reports of a run: built once from the result store, written in several formats."""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from enum import StrEnum
from typing import Final

from agenttrust_core.errors import ObjectNotFoundError
from agenttrust_core.models.domain import RunReport
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.reporting.build import build_report, expectation_failures, model_alias_warning
from agenttrust_core.reporting.formatting import (
    format_case_stats,
    format_count,
    format_duration_ms,
    format_pass_pow,
    format_percent,
    format_usd,
    format_wilson,
)
from agenttrust_core.reporting.html import agent_text, render_html
from agenttrust_core.reporting.json_report import render_json
from agenttrust_core.reporting.junit import render_junit, xml_safe
from agenttrust_core.store.base import ResultStore

__all__ = [
    "REPORT_FILES",
    "ReportFormat",
    "agent_text",
    "build_report",
    "expectation_failures",
    "format_case_stats",
    "format_count",
    "format_duration_ms",
    "format_pass_pow",
    "format_percent",
    "format_usd",
    "format_wilson",
    "load_trajectories",
    "model_alias_warning",
    "render_html",
    "render_json",
    "render_junit",
    "write_reports",
    "xml_safe",
]


class ReportFormat(StrEnum):
    JSON = "json"
    JUNIT = "junit"
    HTML = "html"


REPORT_FILES: Final[Mapping[ReportFormat, tuple[str, str]]] = {
    ReportFormat.JSON: ("reports/report.json", "application/json"),
    ReportFormat.JUNIT: ("reports/junit.xml", "application/xml"),
    ReportFormat.HTML: ("reports/report.html", "text/html"),
}
"""Where each format is stored in the run directory, and its media type."""

_RENDERERS: Final[Mapping[ReportFormat, Callable[[RunReport], bytes]]] = {
    ReportFormat.JSON: render_json,
    ReportFormat.JUNIT: render_junit,
}


def load_trajectories(store: ResultStore, report: RunReport) -> dict[str, Trajectory]:
    """The trajectory of every trial with a stored trace, by trial id."""
    trajectories: dict[str, Trajectory] = {}
    for suite in report.suites:
        for case in suite.cases:
            for trial in case.trials:
                if trial.trace_ref is None:
                    continue
                try:
                    with store.open_trace(report.run.id, trial.trial_id) as stream:
                        spans = stream.read().decode("utf-8", errors="replace")
                except ObjectNotFoundError:
                    continue
                trajectories[trial.trial_id] = Trajectory.from_spans(spans)
    return trajectories


def write_reports(
    store: ResultStore, report: RunReport, formats: Collection[ReportFormat]
) -> tuple[str, ...]:
    """Store the report in each format and return the names written, in format order."""
    written = []
    for report_format in ReportFormat:
        if report_format in formats:
            name, media_type = REPORT_FILES[report_format]
            if report_format is ReportFormat.HTML:
                data = render_html(report, load_trajectories(store, report))
            else:
                data = _RENDERERS[report_format](report)
            store.write_artifact(report.run.id, name, data, media_type)
            written.append(name)
    return tuple(written)
