"""Reports of a run: built once from the result store, written in several formats."""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from enum import StrEnum
from typing import Final

from agenttrust_core.models.domain import RunReport
from agenttrust_core.reporting.build import build_report, expectation_failures
from agenttrust_core.reporting.json_report import render_json
from agenttrust_core.reporting.junit import render_junit, xml_safe
from agenttrust_core.store.base import ResultStore

__all__ = [
    "REPORT_FILES",
    "ReportFormat",
    "build_report",
    "expectation_failures",
    "render_json",
    "render_junit",
    "write_reports",
    "xml_safe",
]


class ReportFormat(StrEnum):
    JSON = "json"
    JUNIT = "junit"


REPORT_FILES: Final[Mapping[ReportFormat, tuple[str, str]]] = {
    ReportFormat.JSON: ("reports/report.json", "application/json"),
    ReportFormat.JUNIT: ("reports/junit.xml", "application/xml"),
}
"""Where each format is stored in the run directory, and its media type."""

_RENDERERS: Final[Mapping[ReportFormat, Callable[[RunReport], bytes]]] = {
    ReportFormat.JSON: render_json,
    ReportFormat.JUNIT: render_junit,
}


def write_reports(
    store: ResultStore, report: RunReport, formats: Collection[ReportFormat]
) -> tuple[str, ...]:
    """Store the report in each format and return the names written, in format order."""
    written = []
    for report_format in ReportFormat:
        if report_format in formats:
            name, media_type = REPORT_FILES[report_format]
            store.write_artifact(report.run.id, name, _RENDERERS[report_format](report), media_type)
            written.append(name)
    return tuple(written)
