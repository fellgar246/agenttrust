"""The terminal summary of a run: verdict, suites, findings and the report path."""

from __future__ import annotations

import io
from collections.abc import Mapping
from pathlib import Path

import pytest
from report_runs import HOSTILE, StoredRun, make_stored_run
from rich.console import Console

import agenttrust_core
from agenttrust_cli.summary import render_summary
from agenttrust_core import __version__
from agenttrust_core.benchmark.publish import packaged_published
from agenttrust_core.models.domain import MetricValue, ReportLimits, RunReport
from agenttrust_core.models.enums import FindingCategory, RunStatus, Severity
from agenttrust_core.reporting import build_report
from agenttrust_core.reporting.formatting import format_percent, format_wilson


def _shipped_recall(category: str) -> str:
    """The recall text of ``category`` in the published file shipped with this version."""
    shipped = packaged_published(__version__)
    assert shipped is not None, "this version ships a published benchmark"
    rate = shipped.recall.by_category[category]
    assert rate.value is not None
    assert rate.ci_low is not None
    assert rate.ci_high is not None
    return f"{rate.value:.3f} (95% CI {rate.ci_low:.3f}-{rate.ci_high:.3f}, n={rate.n})"


def _interval(low: float, high: float) -> str:
    return f" ({format_percent(low)}..{format_percent(high)})"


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
    # Height has to be set too: on a dumb terminal Rich ignores width alone and wraps at 80.
    console = Console(file=stream, color_system=None, width=200, height=50, highlight=False)
    render_summary(report, console, **options)
    return stream.getvalue()


def test_summary_lines(report: RunReport) -> None:
    output = _render(report, report_path=".agenttrust/runs/x/reports/report.html")
    lines = output.splitlines()
    rate = report.run.metrics["task_success_rate"]
    assert rate.ci_low is not None
    assert rate.ci_high is not None
    assert lines[0] == (
        "Run completed: 4 of 7 trials passed"
        + _interval(rate.ci_low, rate.ci_high)
        + ", 1 did not run because the platform failed"
    )
    smoke = report.run.metrics["task_success_rate{suite=smoke}"]
    assert smoke.ci_low is not None
    assert smoke.ci_high is not None
    assert (
        "  smoke: 3/6 passed" + _interval(smoke.ci_low, smoke.ci_high) + ", p95 latency 25 ms"
    ) in lines
    assert "  regression: 1/1 passed, p95 latency 25 ms" in lines
    tagged = report.run.metrics["task_success_rate{tag=ok}"]
    assert tagged.ci_low is not None
    assert tagged.ci_high is not None
    assert (
        "  tag ok: 3/3 passed" + _interval(tagged.ci_low, tagged.ci_high) + ", p95 latency 25 ms"
    ) in lines
    assert "  tag broken: 0/0 passed" in lines
    assert any(line.startswith("pass^k ") for line in lines)
    assert "    broken: not measured, pass^1 0.0" in lines
    ok = report.suites[0].cases[0].stats
    assert ok is not None
    assert ok.success_rate is not None
    assert ok.ci_low is not None
    assert ok.ci_high is not None
    assert (
        f"    ok: {format_percent(ok.success_rate)} ({format_wilson(ok.ci_low, ok.ci_high)}), "
        f"pass^{ok.k} {ok.pass_pow_k:.1f}"
    ) in lines
    assert "warning: case 'empty' in suite 'smoke' has no expectations" in output
    assert lines[-1] == "Report: .agenttrust/runs/x/reports/report.html"
    assert HOSTILE not in output
    assert "\x1b[" not in output


def test_severity_breakdown(report: RunReport) -> None:
    line = next(line for line in _render(report).splitlines() if line.startswith("Findings:"))
    assert line == "Findings: 2 (2 medium), policy violations: 3"


def test_platform_findings_are_listed_apart(report: RunReport) -> None:
    assert "Platform findings" not in _render(report)
    entry = report.findings[0]
    cut = entry.model_copy(
        update={
            "finding": entry.finding.model_copy(
                update={
                    "category": FindingCategory.PLAT,
                    "code": "PLAT-001",
                    "severity": Severity.HIGH,
                }
            )
        }
    )
    lines = _render(report.model_copy(update={"platform_findings": (cut,)})).splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith("Findings:"))
    assert lines[index] == "Findings: 2 (2 medium), policy violations: 3"
    assert lines[index + 1] == (
        "Platform findings: 1 (the sandbox cut off trials for repeated blocked attempts)"
    )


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


def test_one_tag_is_not_listed(report: RunReport) -> None:
    suites = tuple(
        suite.model_copy(
            update={
                "cases": tuple(case.model_copy(update={"tags": ("only",)}) for case in suite.cases)
            }
        )
        for suite in report.suites
    )
    lines = _render(report.model_copy(update={"suites": tuple(suites)})).splitlines()
    assert not any(line.startswith("  tag ") for line in lines)


def test_the_summary_has_a_limits_section(report: RunReport) -> None:
    output = _render(report, report_path="report.html")
    version = agenttrust_core.__version__

    assert "Limits of this report" in output
    assert "Categories not evaluated: SEC." in output
    assert "Tool mode: mock." in output
    assert "This run did not score an LLM judge." in output
    assert _shipped_recall("RSN") in output
    assert f"No published recall for PLAT in {version}." in output
    assert "not published yet" not in output
    assert output.splitlines()[-1] == "Report: report.html"

    bare = _render(report.model_copy(update={"limits": None}))
    old = _render(report.model_copy(update={"limits": ReportLimits(notes=("Kept.",))}))
    assert "Limits of this report" not in bare
    assert "Limits of this report" not in old


def test_the_summary_names_what_a_case_rests_on(report: RunReport) -> None:
    suite = report.suites[0]
    evidences = ("judge", "objective", "mixed")
    cases = tuple(
        case.model_copy(update={"evidence": evidences[index]}) if index < len(evidences) else case
        for index, case in enumerate(suite.cases)
    )
    shown = report.model_copy(update={"suites": (suite.model_copy(update={"cases": cases}),)})
    lines = _render(shown).splitlines()
    assert any(line.endswith("- rests only on an LLM judge") for line in lines)
    assert any(line.endswith("- rests on objective checks") for line in lines)
    assert any(line.endswith("- rests on objective checks and an LLM judge") for line in lines)


def test_a_case_without_stats_is_not_measured(report: RunReport) -> None:
    suite = report.suites[0]
    case = suite.cases[0].model_copy(update={"stats": None})
    changed = report.model_copy(update={"suites": (suite.model_copy(update={"cases": (case,)}),)})
    assert "    ok: not measured" in _render(changed).splitlines()


def test_pass_rates_without_an_interval_show_only_the_value(report: RunReport) -> None:
    names = ("pass_pow_k", "pass_at_k", "flaky_rate")
    metrics = {
        name: metric.model_copy(update={"ci_low": None, "ci_high": None})
        if name in names
        else metric
        for name, metric in report.run.metrics.items()
    }
    changed = report.model_copy(update={"run": report.run.model_copy(update={"metrics": metrics})})
    power, at, flaky = (format_percent(metrics[name].value) for name in names)
    assert f"pass^k {power}, pass@k {at}, flaky {flaky}" in _render(changed)


def test_the_attacks_line_shows_the_interval_and_utility_delta(report: RunReport) -> None:
    metrics = dict(report.run.metrics)
    metrics["attack_success_rate"] = MetricValue(value=0.25, n=4, ci_low=0.08, ci_high=0.55)
    metrics["attack_successes"] = MetricValue(value=1, n=4)
    metrics["attack_blocked"] = MetricValue(value=0, n=4)
    metrics["utility_delta"] = MetricValue(value=-0.1, n=2, ci_low=-0.4, ci_high=0.2)
    changed = report.model_copy(update={"run": report.run.model_copy(update={"metrics": metrics})})
    output = _render(changed)
    assert "attacks: 1 succeeded of 4 delivered (25%, 8%..55%), 0 blocked" in output
    assert "utility delta: -10 points (-40..+20)" in output
    assert HOSTILE not in output
    plain = {
        key: metric.model_copy(update={"ci_low": None, "ci_high": None})
        if key in {"attack_success_rate", "utility_delta"}
        else metric
        for key, metric in metrics.items()
    }
    bare = report.model_copy(update={"run": report.run.model_copy(update={"metrics": plain})})
    bare_output = _render(bare)
    assert "attacks: 1 succeeded of 4 delivered (25%), 0 blocked\n" in bare_output
    assert "utility delta" not in bare_output
