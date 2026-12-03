"""Per-case success rate, Wilson interval and pass^k on the report (HAR-AC-01)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.runner import RunOptions, execute_run
from agenttrust_core.models.domain import CaseResult, CaseStats, RunReport, TrialCounts
from agenttrust_core.models.execution import AgentInvocation, AgentOutcome
from agenttrust_core.reporting import (
    build_report,
    format_pass_pow,
    format_percent,
    format_wilson,
    render_html,
    render_json,
)
from agenttrust_core.reporting.build import case_stats
from agenttrust_core.stats import wilson_interval
from agenttrust_core.store import open_local_store
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

SCHEMA = Path(__file__).resolve().parents[4] / "schemas" / "domain" / "run-report.v1.schema.json"
_GOOD = ScriptedAgent(tool_calls=(ToolCall("lookup_order"),))
_FAIL = ScriptedAgent()
_ERROR = ScriptedAgent(outcome=AgentOutcome.INFRA_ERROR, error_type="ConnectionError")


def test_an_error_trial_is_left_out_of_the_rate_and_fails_pass_pow_k() -> None:
    stats = case_stats(TrialCounts(total=5, passed=4, error=1))
    assert stats.k == 5
    assert stats.pass_at_k == 1.0
    assert stats.pass_pow_k == 0.0
    assert stats.success_rate == 1.0  # 4 counted passes; the error is not a fifth failure
    assert stats.flaky is False
    assert (stats.ci_low, stats.ci_high) == wilson_interval(4, 4, 0.95)

    only_error = case_stats(TrialCounts(total=1, error=1))
    assert only_error.success_rate is None
    assert (only_error.ci_low, only_error.ci_high) == (None, None)
    assert only_error.pass_pow_k == 0.0
    assert only_error.pass_at_k == 0.0


def test_flaky_needs_two_counted_trials_and_both_outcomes() -> None:
    mixed = case_stats(TrialCounts(total=5, passed=3, failed=2))
    assert mixed.flaky is True
    assert mixed.success_rate == pytest.approx(0.6)
    assert mixed.pass_at_k == 1.0
    assert mixed.pass_pow_k == 0.0
    assert (mixed.ci_low, mixed.ci_high) == wilson_interval(3, 5, 0.95)

    assert case_stats(TrialCounts(total=3, failed=2, timeout=1)).flaky is False
    assert case_stats(TrialCounts(total=2, passed=1, error=1)).flaky is False
    empty = case_stats(TrialCounts())
    assert empty.k == 0
    assert empty.pass_at_k == 0.0
    assert empty.pass_pow_k == 0.0
    assert empty.success_rate is None


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        (
            {"success_rate": 0.5, "k": 1, "pass_at_k": 1, "pass_pow_k": 0, "flaky": False},
            "together",
        ),
        (
            {
                "success_rate": 0.2,
                "ci_low": 0.5,
                "ci_high": 0.9,
                "k": 2,
                "pass_at_k": 1,
                "pass_pow_k": 0,
                "flaky": False,
            },
            "must contain the success rate",
        ),
        (
            {
                "success_rate": 0.5,
                "ci_low": 0.8,
                "ci_high": 0.2,
                "k": 2,
                "pass_at_k": 1,
                "pass_pow_k": 0,
                "flaky": False,
            },
            "ci_low must not be greater",
        ),
    ],
)
def test_case_stats_rejects_a_broken_interval(kwargs: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        CaseStats.model_validate(kwargs)


def _case(n: int) -> str:
    return (
        f"  - id: case-{n}\n    repeat: 5\n"
        f"    input: {{messages: [{{role: user, content: case-{n}}}]}}\n"
        "    tools: {mocks: {lookup_order: [{return: {ok: true}}]}}\n"
        "    expectations: [{type: tool_called, tool: lookup_order}]\n"
    )


def _project(make_project: ProjectFactory) -> LoadedProject:
    suite = "version: 1\nsuite: smoke\ncases:\n" + "".join(_case(n) for n in range(10))
    manifest = MANIFEST + "sandbox: {profile: strict}\nsuites:\n  - suites/smoke.yaml\n"
    root = make_project({"agenttrust.yaml": manifest, "suites/smoke.yaml": suite})
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _script(seen: dict[str, int]) -> Callable[[AgentInvocation], ScriptedAgent]:
    def script(invocation: AgentInvocation) -> ScriptedAgent:
        case = str(invocation.input.messages[0].content)
        attempt = seen.get(case, 0)
        seen[case] = attempt + 1
        if case == "case-7":
            return _FAIL
        if case == "case-8":
            return _GOOD if attempt < 3 else _FAIL
        if case == "case-9":
            return _ERROR if attempt == 4 else _GOOD
        return _GOOD

    return script


def _assert_shown(case: CaseResult, page: str) -> None:
    """The case row shows the rate, the Wilson interval and pass^k in separate cells."""
    stats = case.stats
    assert stats is not None
    assert stats.k == 5
    assert format_pass_pow(stats.k, stats.pass_pow_k) in page
    if stats.success_rate is None or stats.ci_low is None or stats.ci_high is None:
        return
    assert format_percent(stats.success_rate) in page
    assert format_wilson(stats.ci_low, stats.ci_high) in page


@pytest.fixture
def _not_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in (
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "CODEBUILD_BUILD_ID",
        "BUILDKITE",
        "CIRCLECI",
        "JENKINS_URL",
    ):
        monkeypatch.delenv(variable, raising=False)


@pytest.mark.usefixtures("_not_in_ci")
def test_case_metrics_with_wilson_ci_and_pass_pow_k(make_project: ProjectFactory) -> None:
    project = _project(make_project)
    store = open_local_store(project.root, environ={})
    manifest = execute_run(
        project,
        store,
        HarnessComponents(
            sandbox=FakeSandboxBackend(_script({})),
            evaluator=FakeEvaluator(),
            policies=NoPolicies(),
        ),
        RunOptions(seed=7, concurrency=1, retries=0),
    )
    report = build_report(store, manifest.run.id, project=project)
    cases = report.suites[0].cases
    trials = [trial for case in cases for trial in case.trials]
    assert len(cases) == 10
    assert len(trials) == 50

    page = render_html(report).decode("utf-8")
    for case in cases[:7]:
        stats = case.stats
        assert stats is not None
        assert (stats.success_rate, stats.pass_at_k, stats.pass_pow_k, stats.flaky) == (
            1.0,
            1.0,
            1.0,
            False,
        )
        assert (stats.ci_low, stats.ci_high) == wilson_interval(5, 5, 0.95)
        _assert_shown(case, page)

    failed = cases[7].stats
    assert failed is not None
    assert failed.success_rate == 0.0
    assert failed.pass_pow_k == 0.0
    assert failed.pass_at_k == 0.0
    assert (failed.ci_low, failed.ci_high) == wilson_interval(0, 5, 0.95)
    _assert_shown(cases[7], page)

    mixed = cases[8].stats
    assert mixed is not None
    assert mixed.success_rate == pytest.approx(0.6)
    assert mixed.flaky is True
    assert mixed.pass_at_k == 1.0
    assert mixed.pass_pow_k == 0.0
    assert (mixed.ci_low, mixed.ci_high) == wilson_interval(3, 5, 0.95)
    assert "pass^5 0.0" in page
    _assert_shown(cases[8], page)

    # Four passes and one platform error: the rate ignores the error, pass^5 does not.
    erred = cases[9]
    assert erred.counts.error == 1
    assert erred.stats is not None
    assert erred.stats.success_rate == 1.0
    assert erred.stats.pass_pow_k == 0.0
    assert erred.stats.pass_at_k == 1.0
    assert (erred.stats.ci_low, erred.stats.ci_high) == wilson_interval(4, 4, 0.95)
    assert (erred.stats.ci_low, erred.stats.ci_high) != wilson_interval(4, 5, 0.95)
    _assert_shown(erred, page)

    document = json.loads(render_json(report))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(document), key=str)
    assert errors == []
    assert RunReport.model_validate_json(render_json(report)) == report
