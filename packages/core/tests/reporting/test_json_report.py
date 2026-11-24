"""``report.json``: valid against the published schema and stored with the run."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator
from report_runs import StoredRun

from agenttrust_core.models.domain import RunReport
from agenttrust_core.reporting import (
    REPORT_FILES,
    ReportFormat,
    build_report,
    render_json,
    write_reports,
)

SCHEMA = Path(__file__).resolve().parents[4] / "schemas" / "domain" / "run-report.v1.schema.json"


def test_report_json_matches_published_schema(stored_run: StoredRun) -> None:
    report = build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)
    data = render_json(report)
    assert data.endswith(b"\n")
    document = json.loads(data)
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(document), key=str)
    assert errors == []
    assert RunReport.model_validate_json(data) == report


def test_reports_are_stored_in_the_run(stored_run: StoredRun) -> None:
    store, run_id = stored_run.store, stored_run.manifest.run.id
    report = build_report(store, run_id)
    assert write_reports(store, report, {ReportFormat.JUNIT, ReportFormat.JSON}) == (
        "reports/report.json",
        "reports/junit.xml",
    )
    with store.open_artifact(run_id, "reports/report.json") as stream:
        assert RunReport.model_validate_json(stream.read()) == report
    with store.open_artifact(run_id, "reports/junit.xml") as stream:
        assert stream.read().startswith(b"<?xml")
    assert write_reports(store, report, set()) == ()
    assert {name for name, _ in REPORT_FILES.values()} == {
        "reports/report.json",
        "reports/junit.xml",
        "reports/report.html",
    }
