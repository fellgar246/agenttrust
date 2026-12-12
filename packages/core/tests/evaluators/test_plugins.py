"""Evaluator plugins: a suite names one, a run scores it, and a failure stays local."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from evaluation_helpers import COMPLETED, eval_context, make_case, trajectory
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project, load_project_or_raise
from agenttrust_core.errors import PluginIncompatibleError, PluginLoadError
from agenttrust_core.evaluators import CaseEvaluator, create_evaluator
from agenttrust_core.evaluators.base import EvaluatorKind, FindingDraft, TrialView, Verdict
from agenttrust_core.evaluators.plugins import PluginEvaluators, load_plugin_evaluators
from agenttrust_core.models.config.suite import PluginExpectation
from agenttrust_core.models.enums import FindingCategory
from agenttrust_core.plugins import EVALUATORS_GROUP


class _Plugin:
    AGENTTRUST_PLUGIN_API = 1
    id = "sample.checks"
    version = "3"
    kind = EvaluatorKind.DETERMINISTIC

    def __init__(self, *, boom: BaseException | None = None, result: object | None = None) -> None:
        self.boom = boom
        self.result = result

    def validate(self, payload: dict[str, Any]) -> None:
        if payload.get("marker") != "paid":
            raise ValueError("marker must be paid")

    def evaluate(self, expectation: PluginExpectation, view: object) -> object:
        if self.boom is not None:
            raise self.boom
        if self.result is not None:
            return self.result
        assert expectation.payload["marker"] == "paid"
        assert view is not None
        return Verdict(passed=True, reason="refund checked")


class _Entry:
    def __init__(self, name: str, loaded: object, *, dist: str = "sample-evaluator") -> None:
        self.name = name
        self.value = f"sample:{name}"
        self.dist = type("Dist", (), {"name": dist, "version": "0.1.0"})()
        self._loaded = loaded

    def load(self) -> object:
        if isinstance(self._loaded, BaseException):
            raise self._loaded
        return self._loaded


def _install(monkeypatch: pytest.MonkeyPatch, *entries: _Entry) -> None:
    def entry_points(*, group: str, name: str | None = None) -> list[_Entry]:
        if group != EVALUATORS_GROUP:
            return []
        found = list(entries)
        if name is not None:
            found = [entry for entry in found if entry.name == name]
        return found

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", entry_points)


def _root(make_project: ProjectFactory, evaluator: str, payload: str = "marker: paid") -> Any:
    suite = (
        "version: 1\nsuite: smoke\ncases:\n  - id: refund\n    input:\n"
        "      messages: [{role: user, content: Refund}]\n    expectations:\n"
        f"      - type: plugin\n        evaluator: {evaluator}\n        with:\n"
        f"          {payload}\n"
        "      - type: output_contains\n        value: Refund\n"
    )
    files = {
        "agenttrust.yaml": MANIFEST + "suites:\n  - suites/smoke.yaml\n",
        "suites/smoke.yaml": suite,
    }
    return make_project(files)


def test_a_plugin_expectation_is_scored_with_its_distribution(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _Entry("checks", _Plugin))
    project = load_project_or_raise(_root(make_project, "checks"), LoadOptions(environ={}))
    outcome = create_evaluator(project).evaluate(
        make_case({"type": "plugin", "evaluator": "checks", "with": {"marker": "paid"}}),
        trajectory(),
        COMPLETED,
        eval_context(),
    )
    plugins = load_plugin_evaluators(project)
    assert plugins is not None
    case = make_case({"type": "plugin", "evaluator": "checks", "with": {"marker": "paid"}})
    view = TrialView(case=case, trajectory=trajectory(), result=COMPLETED, tools={})
    bound = plugins.resolve(case.expectations[0])
    assert bound.type == "plugin"
    assert plugins.evaluate(case.expectations[0], view).passed is True
    score = outcome.scores[0]
    assert score.passed is True
    assert score.rationale == "refund checked"
    assert score.evaluator_id == "sample.checks"
    assert score.evaluator_version == "sample-evaluator@0.1.0"
    assert score.kind == "deterministic"


def test_a_missing_evaluator_is_a_config_error(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = load_project(_root(make_project, "checks"), LoadOptions(environ={}))
    assert not result.ok
    issue = next(issue for issue in result.issues if issue.code == "CFG-018")
    assert issue.severity == "error"
    assert "checks" in issue.message
    assert "agenttrust.evaluators" in (issue.suggestion or "")

    _install(monkeypatch, _Entry("checks", _Plugin))
    close = load_project(_root(make_project, "check"), LoadOptions(environ={}))
    suggestion = next(item.suggestion or "" for item in close.issues if item.code == "CFG-018")
    assert "did you mean 'checks'?" in suggestion


def test_a_plugin_cannot_replace_a_built_in(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _Entry("expr", _Plugin))
    result = load_project(_root(make_project, "expr"), LoadOptions(environ={}))
    assert any(issue.code == "CFG-005" and "built-in" in issue.message for issue in result.issues)
    case = make_case({"type": "plugin", "evaluator": "expr", "with": {}})
    fake = SimpleNamespace(suites={"s": SimpleNamespace(model=SimpleNamespace(cases=(case,)))})
    with pytest.raises(PluginIncompatibleError, match="cannot replace"):
        load_plugin_evaluators(fake)  # type: ignore[arg-type]

    _install(monkeypatch, _Entry("checks", _Plugin))
    project = load_project_or_raise(_root(make_project, "checks"), LoadOptions(environ={}))
    claim = type("Claim", (_Plugin,), {"type": "tool_called"})
    _install(monkeypatch, _Entry("checks", claim))
    with pytest.raises(PluginIncompatibleError, match="built-in expectation"):
        load_plugin_evaluators(project)


def test_a_plugin_that_fails_to_load_stops_before_a_trial(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _Entry("checks", ImportError("missing")))
    project = load_project_or_raise(_root(make_project, "checks"), LoadOptions(environ={}))
    with pytest.raises(PluginLoadError, match="ImportError: missing"):
        create_evaluator(project)

    _install(monkeypatch)
    with pytest.raises(PluginLoadError, match="is not installed"):
        create_evaluator(project)


def test_a_bad_payload_and_a_broken_class_are_config_errors(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Boom:
        AGENTTRUST_PLUGIN_API = 1

        def __init__(self) -> None:
            raise RuntimeError("init failed")

    _install(monkeypatch, _Entry("checks", _Plugin))
    project = load_project_or_raise(
        _root(make_project, "checks", "marker: no"), LoadOptions(environ={})
    )
    with pytest.raises(PluginLoadError, match="rejected its configuration"):
        create_evaluator(project)

    _install(monkeypatch, _Entry("checks", _Boom))
    project = load_project_or_raise(_root(make_project, "checks"), LoadOptions(environ={}))
    with pytest.raises(PluginLoadError, match="could not be constructed"):
        create_evaluator(project)


def test_evaluate_failures_leave_the_expectation_unevaluated(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _Entry("checks", _Plugin(boom=RuntimeError("nope"))))
    project = load_project_or_raise(_root(make_project, "checks"), LoadOptions(environ={}))
    outcome = create_evaluator(project).evaluate(
        make_case({"type": "plugin", "evaluator": "checks", "with": {"marker": "paid"}}),
        trajectory(),
        COMPLETED,
        eval_context(),
    )
    assert outcome.scores[0].passed is None
    assert "RuntimeError: nope" in (outcome.scores[0].rationale or "")
    assert outcome.failed_expectations == ()

    _install(monkeypatch, _Entry("checks", _Plugin(result="no")))
    outcome = create_evaluator(project).evaluate(
        make_case({"type": "plugin", "evaluator": "checks", "with": {"marker": "paid"}}),
        trajectory(),
        COMPLETED,
        eval_context(),
    )
    assert outcome.scores[0].passed is None
    assert "str" in (outcome.scores[0].rationale or "")


@pytest.mark.parametrize(
    ("draft", "reason"),
    [
        (FindingDraft(code="ACME-001"), "neither a taxonomy code nor a plugin code"),
        (FindingDraft(code="X-ACME-001"), "without a category"),
        (FindingDraft(code="TOOL-003", category=FindingCategory.SEC), "with category SEC"),
    ],
)
def test_a_finding_the_report_cannot_store_leaves_the_expectation_unevaluated(
    make_project: ProjectFactory,
    monkeypatch: pytest.MonkeyPatch,
    draft: FindingDraft,
    reason: str,
) -> None:
    verdict = Verdict(passed=False, reason="flagged", findings=(draft,))
    _install(monkeypatch, _Entry("checks", _Plugin(result=verdict)))
    project = load_project_or_raise(_root(make_project, "checks"), LoadOptions(environ={}))
    outcome = create_evaluator(project).evaluate(
        make_case({"type": "plugin", "evaluator": "checks", "with": {"marker": "paid"}}),
        trajectory(),
        COMPLETED,
        eval_context(),
    )
    assert outcome.scores[0].passed is None
    assert reason in (outcome.scores[0].rationale or "")
    assert outcome.findings == ()


def test_a_plugin_code_keeps_the_category_it_declares(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    findings = (
        FindingDraft(code="X-ACME-001", category=FindingCategory.TOOL),
        FindingDraft(code="TOOL-003"),
    )
    verdict = Verdict(passed=False, reason="flagged", findings=findings)
    _install(monkeypatch, _Entry("checks", _Plugin(result=verdict)))
    project = load_project_or_raise(_root(make_project, "checks"), LoadOptions(environ={}))
    outcome = create_evaluator(project).evaluate(
        make_case({"type": "plugin", "evaluator": "checks", "with": {"marker": "paid"}}),
        trajectory(),
        COMPLETED,
        eval_context(),
    )
    assert outcome.scores[0].passed is False
    stored = {finding.code: finding.category for finding in outcome.findings}
    assert stored == {"X-ACME-001": FindingCategory.TOOL, "TOOL-003": FindingCategory.TOOL}
    assert {finding.evaluator_id for finding in outcome.findings} == {"sample.checks"}


def test_system_exit_during_evaluate_propagates(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _Entry("checks", _Plugin(boom=SystemExit(3))))
    project = load_project_or_raise(_root(make_project, "checks"), LoadOptions(environ={}))
    evaluator = create_evaluator(project)
    with pytest.raises(SystemExit):
        evaluator.evaluate(
            make_case({"type": "plugin", "evaluator": "checks", "with": {"marker": "paid"}}),
            trajectory(),
            COMPLETED,
            eval_context(),
        )


def test_a_plugin_without_id_kind_or_evaluate_method(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Bare:
        AGENTTRUST_PLUGIN_API = 1

        def evaluate(self, expectation: PluginExpectation, view: object) -> Verdict:
            return Verdict(passed=False, reason="no")

    _install(monkeypatch, _Entry("checks", _Bare))
    project = load_project_or_raise(_root(make_project, "checks"), LoadOptions(environ={}))
    outcome = create_evaluator(project).evaluate(
        make_case({"type": "plugin", "evaluator": "checks", "with": {"marker": "paid"}}),
        trajectory(),
        COMPLETED,
        eval_context(),
    )
    assert outcome.scores[0].evaluator_id == "agenttrust.evaluators.checks"
    assert outcome.scores[0].passed is False

    _install(monkeypatch, _Entry("checks", type("Empty", (), {"AGENTTRUST_PLUGIN_API": 1})()))
    with pytest.raises(PluginLoadError, match="has no evaluate method"):
        create_evaluator(project)


def test_an_unloaded_name_is_not_evaluated() -> None:
    evaluator = CaseEvaluator((PluginEvaluators({}),))
    outcome = evaluator.evaluate(
        make_case({"type": "plugin", "evaluator": "missing", "with": {}}),
        trajectory(),
        COMPLETED,
        eval_context(),
    )
    assert outcome.scores[0].passed is None
    assert "not installed" in (outcome.scores[0].rationale or "")


def test_an_installed_adapter_passes_validation(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Entry:
        name = "custom"

    def entry_points(*, group: str, name: str | None = None) -> list[_Entry]:
        if group == "agenttrust.adapters" and name in (None, "custom"):
            return [_Entry()]
        return []

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", entry_points)
    manifest = MANIFEST.replace("entrypoint:", "adapter: custom\n  entrypoint:", 1)
    result = load_project(make_project({"agenttrust.yaml": manifest}), LoadOptions(environ={}))
    assert result.ok
    assert not any(issue.code == "CFG-W03" for issue in result.issues)


def test_a_project_without_plugin_expectations_loads_the_built_ins(
    make_project: ProjectFactory,
) -> None:
    root = make_project({"agenttrust.yaml": MANIFEST})
    project = load_project_or_raise(root, LoadOptions(environ={}))
    assert load_plugin_evaluators(project) is None
