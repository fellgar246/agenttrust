"""The comparison report presents stored evidence as inert, deterministic HTML."""

from __future__ import annotations

from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path

from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.experiments import compare_runs
from agenttrust_core.experiments.trajectories import (
    AttemptTrajectory,
    CaseTrajectoryDiff,
    StepView,
    TrajectoryEdit,
)
from agenttrust_core.models.domain import CostQualityFrontier, MetricDiff, MetricValue
from agenttrust_core.models.enums import MinEffectRepeatsStatus, Severity, TrialStatus
from agenttrust_core.reporting.compare_html import render_compare_html
from agenttrust_core.reporting.html import CSP

NOW = datetime(2026, 12, 13, 12, 30, tzinfo=UTC)
HOSTILE = '<script>"quoted name"</script>'


class Page(HTMLParser):
    def __init__(self, content: str) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str, str]] = []
        self.feed(content)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attributes.extend((tag, key, value or "") for key, value in attrs)


def test_comparison_is_deterministic_and_escapes_every_user_label(tmp_path: Path) -> None:
    baseline, candidate = (make_run((TrialSpec("steady"),)) for _ in range(2))
    runs = (baseline[0].run, candidate[0].run)
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, runs[0].id, [runs[1].id])
    comparison = experiment.comparisons[0]
    case = comparison.cases[0].model_copy(
        update={"suite": HOSTILE, "case_id": HOSTILE, "severity": Severity.CRITICAL}
    )
    trajectory = CaseTrajectoryDiff(
        suite="smoke",
        case_id="steady",
        attempts=(
            AttemptTrajectory(
                attempt=1,
                edits=(
                    TrajectoryEdit(
                        change="changed",
                        baseline=StepView(kind="agent", label=HOSTILE),
                        candidate=StepView(kind="tool", label=HOSTILE),
                    ),
                    TrajectoryEdit(
                        change="only_candidate", candidate=StepView(kind="tool", label="tool")
                    ),
                ),
            ),
        ),
    ).model_copy(update={"suite": HOSTILE, "case_id": HOSTILE})
    modified = experiment.model_copy(
        update={"comparisons": (comparison.model_copy(update={"cases": (case,)}),)}
    )
    tags = [("other", runs[0].id), (HOSTILE, runs[0].id)]
    data = render_compare_html(modified, runs, trajectory=trajectory, tags=tags, now=NOW)
    repeated = render_compare_html(
        modified, tuple(reversed(runs)), trajectory=trajectory, tags=tags[::-1], now=NOW
    )
    assert data == repeated
    html = data.decode()
    page = Page(html)
    attrs = page.attributes
    assert "script" not in page.tags
    assert HOSTILE not in html
    assert html.count("&lt;script&gt;&#34;quoted name&#34;&lt;/script&gt;") == 7
    assert not any(attr.startswith("on") for _, attr, _ in attrs)
    assert ("meta", "content", CSP) in attrs
    ids = [value for _, attr, value in attrs if attr == "id"]
    assert len(ids) == len(set(ids))
    assert all(
        value.startswith("#") and value[1:] in ids for _, attr, value in attrs if attr == "href"
    )
    assert ("th", "scope", "col") in attrs
    assert ("th", "scope", "row") in attrs
    assert "<link" not in html
    assert "@import" not in html
    assert "Generated 2026-12-13 12:30 UTC" in html
    assert 'aria-labelledby="frontier-plot-title frontier-plot-description"' in html


def test_comparison_explains_unavailable_metrics_cases_and_frontier(tmp_path: Path) -> None:
    baseline, candidate = (make_run((TrialSpec("steady"),)) for _ in range(2))
    runs = (baseline[0].run, candidate[0].run)
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, runs[0].id, [runs[1].id])
    comparison = experiment.comparisons[0].model_copy(update={"metrics": (), "cases": ()})
    modified = experiment.model_copy(update={"comparisons": (comparison,), "frontier": None})
    html = render_compare_html(modified, runs, now=NOW).decode()
    assert "Not measured for paired cases." in html
    assert "No paired metrics are available" in html
    assert "No cost\u2013quality frontier was computed" in html
    assert 'id="security"' not in html
    assert 'id="trajectory"' not in html
    assert 'id="frontier-plot-title"' not in html


def test_comparison_distinguishes_verdict_directions_and_minimum_effect_states(
    tmp_path: Path,
) -> None:
    baseline = make_run((TrialSpec("lost"), TrialSpec("fixed", status=TrialStatus.FAILED)))
    candidate = make_run((TrialSpec("lost", status=TrialStatus.FAILED), TrialSpec("fixed")))
    runs = (baseline[0].run, candidate[0].run)
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, runs[0].id, [runs[1].id])
    comparison = experiment.comparisons[0]
    rate = MetricValue(value=0.5, ci_low=0.3, ci_high=0.7, n=24)
    improved = MetricDiff(
        metric="task_success_rate",
        baseline=rate,
        candidate=MetricValue(value=0.6, ci_low=0.4, ci_high=0.8, n=24),
        delta=0.1,
        p_adjusted=0.02,
        significant=True,
        n_cases=12,
        cases_for_min_effect=7,
        repeats_for_min_effect=2,
        min_effect_repeats_status=MinEffectRepeatsStatus.ENOUGH,
        suggested_cases=7,
        suggested_repeats=2,
        labels={"suite": "smoke"},
    )
    greater = improved.model_copy(
        update={
            "labels": {},
            "min_effect_repeats_status": MinEffectRepeatsStatus.MORE_REPEATS,
            "cases_for_min_effect": 42,
            "repeats_for_min_effect": 4,
        }
    )
    fewer = improved.model_copy(
        update={"metric": "latency_p95_ms", "min_effect_repeats_status": None}
    )
    unknown = improved.model_copy(update={"metric": "x-unknown", "min_effect_repeats_status": None})
    raw = MetricDiff(
        metric="policy_violations",
        labels={"severity": "high"},
        baseline=MetricValue(value=3),
        candidate=MetricValue(value=5),
        delta=2,
        p_value=0.04,
        n_cases=12,
    )
    more_cases = improved.model_copy(
        update={
            "repeats_for_min_effect": None,
            "min_effect_repeats_status": MinEffectRepeatsStatus.MORE_CASES,
        }
    )
    no_variance = improved.model_copy(
        update={
            "cases_for_min_effect": None,
            "repeats_for_min_effect": None,
            "min_effect_repeats_status": MinEffectRepeatsStatus.INSUFFICIENT_VARIANCE,
        }
    )
    assert experiment.frontier is not None
    partial = CostQualityFrontier(points=experiment.frontier.points[:1])
    modified = experiment.model_copy(
        update={
            "baseline_mode": "fresh",
            "comparisons": (
                comparison.model_copy(
                    update={
                        "metrics": (improved, greater, fewer, unknown, raw, more_cases, no_variance)
                    }
                ),
            ),
            "min_effect": 0.05,
            "frontier": partial,
        }
    )
    html = render_compare_html(modified, runs, now=NOW).decode()
    assert "7 paired cases (enough)" in html
    assert "2 repeats per case per side (enough)" in html
    assert "42 paired cases" in html
    assert "4 repeats per case per side" in html
    assert "More cases required at any repeat count" in html
    assert "Repeat estimate unavailable with the variance in these runs" in html
    assert "task_success_rate (suite=smoke) 7" in html
    assert "Improvement" in html
    assert "Regression" in html
    assert "Significant change" in html
    assert "No adjusted verdict" in html
    assert "Raw p 0.04" in html
    assert 'class="cmp-interval"' in html
    assert "+0.1 ms" in html
    assert "The fresh baseline reran the baseline revision" in html
    assert 'id="frontier-plot-title"' not in html
