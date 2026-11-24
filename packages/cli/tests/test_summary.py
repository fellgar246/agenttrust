"""The terminal summary of a run: verdict, suites, findings and the report path."""

from __future__ import annotations

import io
from collections.abc import Mapping
from pathlib import Path

import pytest
from report_runs import HOSTILE, StoredRun, make_stored_run
from rich.console import Console

from agenttrust_cli.summary import render_summary
from agenttrust_core.models.domain import RunReport
from agenttrust_core.models.enums import RunStatus
from agenttrust_core.reporting import build_report


@pytest.fixture
def stored_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> StoredRun:
    for variable in ("CI", "GITHUB_ACTIONS", "GITLAB_CI"):
        monkeypatch.delenv(variable, raising=False)

    def make(files: Mapping[str, str]) -> Path:
        root = tmp_path / "project"
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return root

    return make_stored_run(make)


@pytest.fixture
def report(stored_run: StoredRun) -> RunReport:
    return build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)


def _render(report: RunReport, **options: str) -> str:
    stream = io.StringIO()
    console = Console(file=stream, color_system=None, width=200, highlight=False)
    render_summary(report, console, **options)
    return stream.getvalue()


def test_summary_lines(report: RunReport) -> None:
    output = _render(report, report_path=".agenttrust/runs/x/reports/report.html")
    lines = output.splitlines()
    assert lines[0] == (
        "Run completed: 4 of 7 trials passed, 1 did not run because the platform failed"
    )
    assert lines[1] == "  smoke: 3/6 passed, p95 latency 25 ms"
    assert lines[2] == "  regression: 1/1 passed, p95 latency 25 ms"
    assert "warning: case 'empty' in suite 'smoke' has no expectations" in output
    assert lines[-1] == "Report: .agenttrust/runs/x/reports/report.html"
    assert HOSTILE not in output
    assert "\x1b[" not in output


def test_severity_breakdown(report: RunReport) -> None:
    line = _render(report).splitlines()[3]
    assert line == "Findings: 2, policy violations: 3 (2 medium)"


@pytest.mark.parametrize(
    ("status", "label"),
    [
        (RunStatus.FAILED, "Run failed"),
        (RunStatus.CANCELLED, "Run cancelled"),
        (RunStatus.RUNNING, "Run running"),
    ],
)
def test_other_statuses(report: RunReport, status: RunStatus, label: str) -> None:
    changed = report.model_copy(update={"run": report.run.model_copy(update={"status": status})})
    assert _render(changed).startswith(label + ":")


def test_quiet_run(report: RunReport) -> None:
    counts = report.run.counts.model_copy(update={"error": 0})
    quiet = report.model_copy(
        update={
            "run": report.run.model_copy(update={"counts": counts, "metrics": {}}),
            "findings": (),
            "violations": (),
            "warnings": (),
        }
    )
    output = _render(quiet)
    assert output.splitlines()[0] == "Run completed: 4 of 7 trials passed"
    assert "  smoke: 3/6 passed\n" in output
    assert "Findings: 0, policy violations: 0\n" in output
    assert "warning" not in output
    assert "Report:" not in output
