"""A gate check adds rounds in one extension run and does not repeat them."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import GateCheckError
from agenttrust_core.gates import GateOptions, check_gate
from agenttrust_core.gates.adaptive import load_rerun_note
from agenttrust_core.harness.extension import extend_inconclusive
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.runner import RunOptions, execute_run
from agenttrust_core.models.enums import ConditionOutcome, GateResult, RunStatus, RunTrigger
from agenttrust_core.stats.proportions import binary_rows
from agenttrust_core.store import RunUpdate, open_local_store
from agenttrust_core.store.base import CostSummary
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

GOOD = ScriptedAgent(tool_calls=(ToolCall("lookup_order", {"order_id": "1"}),))


def _record_attempt(root: Path) -> None:
    """A cassette that recorded attempt 1 and nothing later, plus a matching lock."""
    from datetime import UTC, datetime

    from agenttrust_core.llm import request_key
    from agenttrust_core.llm.cassettes import CassetteHeader, CassetteRecorder, write_cassette
    from agenttrust_core.llm.lock import update_lock
    from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelResponse

    header = CassetteHeader(
        provider="anthropic",
        model="small-model",
        seed=7,
        recorded_at=datetime.now(UTC),
    )
    request = ModelRequest(messages=(ChatMessage(role="user", content="hi"),))
    response = ModelResponse(
        message=ChatMessage(role="assistant", content="ok"),
        finish_reason="stop",
        source="live",
    )
    directory = root / "cassettes"
    paths: list[Path] = []
    for case in ("a", "b", "c", "d"):
        recorder = CassetteRecorder(header)
        recorder.record(1, request_key("anthropic", "small-model", request), request, response)
        path = directory / "functional" / f"{case}.jsonl"
        write_cassette(path, header, recorder.entries)
        paths.append(path)
    update_lock(directory, paths)


def _case(name: str) -> str:
    return (
        f"  - id: {name}\n    repeat: 3\n"
        "    input: {messages: [{role: user, content: hi}]}\n"
        "    tools: {mocks: {lookup_order: [{return: {ok: true}}]}}\n"
        "    expectations: [{type: tool_called, tool: lookup_order}]\n"
    )


def _project(make_project: ProjectFactory, gate: str) -> LoadedProject:
    suite = "version: 1\nsuite: functional\ncases:\n" + "".join(
        _case(name) for name in ("a", "b", "c", "d")
    )
    manifest = (
        MANIFEST
        + "sandbox: {profile: standard}\n"
        + "suites:\n  - suites/functional.yaml\n"
        + "gates:\n  - gates/release.yaml\n"
    )
    root = make_project(
        {
            "agenttrust.yaml": manifest,
            "suites/functional.yaml": suite,
            "gates/release.yaml": gate,
        }
    )
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _components(agent: ScriptedAgent | object = GOOD) -> HarnessComponents:
    return HarnessComponents(
        sandbox=FakeSandboxBackend(agent),  # type: ignore[arg-type]
        evaluator=FakeEvaluator(),
        policies=NoPolicies(),
    )


def _run(project: LoadedProject, agent: ScriptedAgent | object = GOOD) -> str:
    store = open_local_store(project.root, environ={})
    manifest = execute_run(
        project,
        store,
        _components(agent),
        RunOptions(seed=7, concurrency=1),
    )
    return manifest.run.id


_GATE = """\
version: 1
gate: release
on_inconclusive:
  action: rerun
  max_extra_trials: 80
conditions:
  - id: success
    metric: task_success_rate
    op: ">="
    value: 0.8
"""


@pytest.fixture(autouse=True)
def _no_retry_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """Infrastructure retries would otherwise wait their real backoff."""
    monkeypatch.setattr("agenttrust_core.harness.pipeline.time.sleep", lambda _seconds: None)


def test_an_inconclusive_rate_gains_rounds_until_it_passes(make_project: ProjectFactory) -> None:
    project = _project(make_project, _GATE)
    store = open_local_store(project.root, environ={})
    run_id = _run(project)
    report = extend_inconclusive(
        store, project, ("release",), run_id, _components(), budget_usd=None
    )
    assert report.extension_run_id is not None
    assert report.extra_trials == 48
    extension = store.get_run(report.extension_run_id)
    assert extension.run.trigger is RunTrigger.RERUN
    assert extension.run.extends == run_id
    assert extension.run.resumptions == ()
    decision = check_gate(
        store,
        project,
        "release",
        run_id,
        GateOptions(rerun=report),
    )
    assert decision.result is GateResult.PASS
    assert decision.blocked is False
    condition = decision.conditions[0]
    assert condition.outcome is ConditionOutcome.PASS
    assert condition.reason is not None
    assert "mean of these cases" in condition.reason
    assert decision.extension_run_id == report.extension_run_id
    plain = check_gate(store, project, "release", run_id)
    assert plain.extension_run_id == report.extension_run_id
    assert plain.extra_trials == report.extra_trials
    assert plain.extra_cost_usd == report.extra_cost_usd
    store.write_artifact(
        report.extension_run_id,
        "reports/rerun.json",
        b'{"extension_run_id": 1}',
        "application/json",
    )
    blank = check_gate(store, project, "release", run_id)
    assert blank.extension_run_id is None
    assert blank.extra_trials == 0
    again = extend_inconclusive(
        store, project, ("release",), run_id, _components(), budget_usd=None
    )
    assert again.extension_run_id == report.extension_run_id
    assert again.extra_trials == report.extra_trials
    from agenttrust_core.harness import CaseFilter
    from agenttrust_core.harness.planning import last_failed_filter

    _kept, why = last_failed_filter(CaseFilter(suites=frozenset({"functional"})), project, store)
    assert why == "clear"
    from agenttrust_core.gates.summary import render_summary, render_text

    assert "extension" in render_text(decision)
    assert "Extension:" in render_summary(decision)
    assert load_rerun_note(store, run_id) is None
    store.write_artifact(report.extension_run_id, "reports/rerun.json", b"[]", "application/json")
    assert load_rerun_note(store, report.extension_run_id) is None


def test_the_cap_the_budget_and_a_missing_cassette_stop_without_a_decision(
    make_project: ProjectFactory,
) -> None:
    capped = _GATE.replace("max_extra_trials: 80", "max_extra_trials: 0")
    project = _project(make_project, capped)
    store = open_local_store(project.root, environ={})
    run_id = _run(project)
    report = extend_inconclusive(
        store, project, ("release",), run_id, _components(), budget_usd=None
    )
    assert report.extension_run_id is None
    assert report.conditions[0].stop == "max_extra_trials"
    capped_decision = check_gate(
        store,
        project,
        "release",
        run_id,
        GateOptions(rerun=report),
    )
    assert capped_decision.conditions[0].reason is not None
    assert "max_extra_trials" in capped_decision.conditions[0].reason

    store.update_run(run_id, RunUpdate(cost=CostSummary(usd=Decimal("10"))))
    roomy = _project(make_project, _GATE)
    # The capped project is a different root. Rebuild the budget case on it by
    # raising the cap in a second project.
    del roomy
    budget_project = _project(make_project, _GATE)
    budget_store = open_local_store(budget_project.root, environ={})
    budget_run = _run(budget_project)
    budget_store.update_run(budget_run, RunUpdate(cost=CostSummary(usd=Decimal("10"))))
    stopped = extend_inconclusive(
        budget_store,
        budget_project,
        ("release",),
        budget_run,
        _components(),
        budget_usd=Decimal("0.01"),
    )
    assert stopped.extension_run_id is None
    assert stopped.conditions[0].stop == "budget_exhausted"

    replay = execute_run(
        budget_project,
        budget_store,
        _components(),
        RunOptions(seed=7, concurrency=1, model_mode="replay", replay=True),
    )
    _record_attempt(budget_project.root)
    missing = extend_inconclusive(
        budget_store,
        budget_project,
        ("release",),
        replay.run.id,
        _components(),
        budget_usd=None,
    )
    assert missing.extension_run_id is None
    assert missing.conditions[0].stop == "cassette_missing"


def test_a_second_gate_with_action_none_does_not_run(make_project: ProjectFactory) -> None:
    gate = _GATE.replace("action: rerun", "action: none")
    project = _project(make_project, gate)
    store = open_local_store(project.root, environ={})
    run_id = _run(project)
    report = extend_inconclusive(
        store, project, ("release",), run_id, _components(), budget_usd=None
    )
    assert report.extension_run_id is None
    assert report.conditions == ()


def test_a_changed_project_is_refused_before_spending(make_project: ProjectFactory) -> None:
    project = _project(make_project, _GATE)
    store = open_local_store(project.root, environ={})
    run_id = _run(project)
    path = project.root / "agenttrust.yaml"
    text = path.read_text(encoding="utf-8").replace("small-model", "other-model")
    path.write_text(text, encoding="utf-8")
    changed = load_project_or_raise(project.root, LoadOptions(environ={}, dotenv=False))
    with pytest.raises(GateCheckError, match="no longer matches"):
        extend_inconclusive(store, changed, ("release",), run_id, _components(), budget_usd=None)


def test_ctrl_c_cancels_the_extension_and_stores_no_decision(
    make_project: ProjectFactory,
) -> None:
    project = _project(make_project, _GATE)
    seen = {"n": 0}

    def agent(_invocation: object) -> ScriptedAgent:
        seen["n"] += 1
        if seen["n"] > 12:
            raise KeyboardInterrupt
        return GOOD

    store = open_local_store(project.root, environ={})
    run_id = _run(project, agent)
    with pytest.raises(KeyboardInterrupt):
        extend_inconclusive(
            store, project, ("release",), run_id, _components(agent), budget_usd=None
        )
    extensions = [
        summary for summary in store.list_runs(limit=10) if summary.trigger is RunTrigger.RERUN
    ]
    assert len(extensions) == 1
    extension_id = extensions[0].run_id
    assert store.get_run(extension_id).run.status is RunStatus.CANCELLED
    note = load_rerun_note(store, extension_id)
    assert note is not None
    assert note.conditions[0].stop == "cancelled"
    again = extend_inconclusive(
        store, project, ("release",), run_id, _components(agent), budget_usd=None
    )
    assert again == note
    decision = check_gate(store, project, "release", run_id)
    assert decision.extension_run_id == extension_id
    assert decision.conditions[0].rerun_stop == "cancelled"
    assert decision.conditions[0].outcome is ConditionOutcome.INCONCLUSIVE


def test_an_extension_left_without_a_note_is_noted_as_cancelled(
    make_project: ProjectFactory,
) -> None:
    import json
    from datetime import UTC, datetime, timedelta

    project = _project(make_project, _GATE)
    store = open_local_store(project.root, environ={})
    run_id = _run(project)
    report = extend_inconclusive(
        store, project, ("release",), run_id, _components(), budget_usd=None
    )
    assert report.extension_run_id is not None
    folder = project.root / ".agenttrust" / "runs" / report.extension_run_id
    (folder / "reports" / "rerun.json").unlink()
    path = folder / "manifest.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["run"]["status"] = "running"
    payload["run"]["finished_at"] = None
    payload["run"]["heartbeat_at"] = datetime.now(UTC).isoformat()
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(GateCheckError, match="another gate check"):
        extend_inconclusive(store, project, ("release",), run_id, _components(), budget_usd=None)

    old = datetime.now(UTC) - timedelta(hours=1)
    payload["run"]["started_at"] = (old - timedelta(minutes=1)).isoformat()
    payload["run"]["heartbeat_at"] = old.isoformat()
    path.write_text(json.dumps(payload), encoding="utf-8")
    noted = extend_inconclusive(
        store, project, ("release",), run_id, _components(), budget_usd=None
    )
    assert noted.extension_run_id == report.extension_run_id
    assert noted.extra_trials == report.extra_trials
    assert noted.conditions[0].stop == "cancelled"
    assert noted.conditions[0].added == report.extra_trials
    assert load_rerun_note(store, report.extension_run_id) == noted


def test_one_error_is_retried_and_a_second_stops_the_rerun(make_project: ProjectFactory) -> None:
    from agenttrust_core.models.execution import AgentOutcome

    failed = ScriptedAgent(outcome=AgentOutcome.INFRA_ERROR)
    project = _project(make_project, _GATE)
    seen = {"n": 0}

    def once(_invocation: object) -> ScriptedAgent:
        seen["n"] += 1
        return failed if seen["n"] in {13, 14, 15} else GOOD

    store = open_local_store(project.root, environ={})
    run_id = _run(project, once)
    warned: list[int] = []
    report = extend_inconclusive(
        store,
        project,
        ("release",),
        run_id,
        budget_usd=None,
        on_cost=lambda trials, _usd: warned.append(trials),
        load=lambda: _components(once),
    )
    assert report.conditions[0].stop == "decided"
    assert seen["n"] == 63
    assert warned == [80]

    def failing_after_the_base() -> object:
        seen = {"n": 0}

        def agent(_invocation: object) -> ScriptedAgent:
            seen["n"] += 1
            return failed if seen["n"] > 12 else GOOD

        return agent

    roomy = _project(make_project, _GATE)
    roomy_agent = failing_after_the_base()
    roomy_store = open_local_store(roomy.root, environ={})
    roomy_run = _run(roomy, roomy_agent)
    retried = extend_inconclusive(
        roomy_store, roomy, ("release",), roomy_run, _components(roomy_agent), budget_usd=None
    )
    assert retried.conditions[0].stop == "trial_error"

    priced = _project(make_project, _GATE)
    priced_agent = failing_after_the_base()
    priced_store = open_local_store(priced.root, environ={})
    priced_run = _run(priced, priced_agent)
    broke = extend_inconclusive(
        priced_store,
        priced,
        ("release",),
        priced_run,
        _components(priced_agent),
        budget_usd=Decimal("0.001"),
    )
    assert broke.conditions[0].stop == "budget_exhausted"

    tight = _GATE.replace("max_extra_trials: 80", "max_extra_trials: 4")
    other = _project(make_project, tight)
    calls = {"n": 0}

    def twice(_invocation: object) -> ScriptedAgent:
        calls["n"] += 1
        return failed if calls["n"] > 12 else GOOD

    other_store = open_local_store(other.root, environ={})
    other_run = _run(other, twice)
    stopped = extend_inconclusive(
        other_store, other, ("release",), other_run, _components(twice), budget_usd=None
    )
    assert stopped.conditions[0].stop == "trial_error"


def test_a_run_that_cannot_be_extended_is_refused(make_project: ProjectFactory) -> None:
    import json

    project = _project(make_project, _GATE)
    store = open_local_store(project.root, environ={})
    run_id = _run(project)
    path = project.root / ".agenttrust" / "runs" / run_id / "manifest.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["run"]["status"] = "running"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(GateCheckError, match="completed"):
        extend_inconclusive(store, project, ("release",), run_id, _components(), budget_usd=None)

    payload["run"]["status"] = "completed"
    payload["run"]["policies_disabled"] = True
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(GateCheckError, match="without its policies"):
        extend_inconclusive(store, project, ("release",), run_id, _components(), budget_usd=None)

    text = (project.root / "agenttrust.yaml").read_text(encoding="utf-8")
    (project.root / "agenttrust.yaml").write_text(
        text.replace("project: demo", "project: other", 1), encoding="utf-8"
    )
    renamed = load_project_or_raise(project.root, LoadOptions())
    payload["run"]["policies_disabled"] = False
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(GateCheckError, match="belongs to project"):
        extend_inconclusive(store, renamed, ("release",), run_id, _components(), budget_usd=None)

    payload["run"]["project"] = "other"
    payload["run"]["stop_reason"] = "budget"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(GateCheckError, match="completed"):
        extend_inconclusive(store, renamed, ("release",), run_id, _components(), budget_usd=None)


def test_rerun_edges(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Branches that do not need another full sequence of rounds."""
    from types import SimpleNamespace

    from agenttrust_core.errors import EmptyPlanError, HarnessError
    from agenttrust_core.experiments.cases import suite_severities
    from agenttrust_core.gates.adaptive import ActiveCondition
    from agenttrust_core.harness import extension as extension_module
    from agenttrust_core.judges.service import judge_cassette
    from agenttrust_core.models.config.suite import LlmJudgeExpectation

    project = _project(make_project, _GATE)
    store = open_local_store(project.root, environ={})
    run_id = _run(project)
    with pytest.raises(GateCheckError, match="no runner"):
        extend_inconclusive(store, project, ("release",), run_id, budget_usd=None)

    def boom(*_args: object, **_kwargs: object) -> object:
        raise HarnessError("stopped")

    monkeypatch.setattr(extension_module, "execute_run", boom)
    with pytest.raises(GateCheckError, match="stopped"):
        extend_inconclusive(store, project, ("release",), run_id, _components(), budget_usd=None)

    def empty(*_args: object, **_kwargs: object) -> object:
        raise EmptyPlanError("nothing")

    with pytest.raises(GateCheckError, match="nothing"):
        extend_inconclusive(
            store, project, ("release",), run_id, _components(), budget_usd=None, planner=empty
        )

    manifest = store.get_run(run_id)
    bare = manifest.model_copy(update={"run": manifest.run.model_copy(update={"selection": None})})
    with pytest.raises(GateCheckError, match="no stored selection"):
        extension_module._planner(project, bare)
    with pytest.raises(GateCheckError, match="no stored selection"):
        extension_module._options(bare)

    bare_selection = manifest.model_copy(
        update={"run": manifest.run.model_copy(update={"selection": None})}
    )
    with pytest.raises(GateCheckError, match="no stored selection"):
        extension_module._require_extendable(project, bare_selection)
    records = tuple(store.iter_trials(run_id))
    attacked = tuple(
        record.model_copy(
            update={"trial": record.trial.model_copy(update={"campaign": "security"})}
        )
        for record in records
    )
    severities = suite_severities(store, (manifest,))
    binding = project.gates["release"]
    attack_gate = binding.model.model_copy(
        update={
            "conditions": (binding.model.conditions[0].model_copy(update={"campaign": "security"}),)
        }
    )
    attack_binding = binding.model_copy(update={"model": attack_gate})
    attack_project = project.model_copy(
        update={"gates": {**dict(project.gates), "release": attack_binding}}
    )
    real_wilson = extension_module._wilson_inconclusive
    monkeypatch.setattr(extension_module, "_wilson_inconclusive", lambda *_args: True)
    found = extension_module._active(attack_project, ("release",), run_id, attacked, severities)
    assert found[0].stop == "not_rerunnable"
    # A campaign condition is never rerun, so a quarantined case does not change why.
    quarantined = frozenset({(attacked[0].trial.suite, attacked[0].trial.test_case_id)})
    found = extension_module._active(
        attack_project, ("release",), run_id, attacked, severities, quarantined
    )
    assert found[0].stop == "not_rerunnable"
    monkeypatch.setattr(extension_module, "_wilson_inconclusive", real_wilson)
    from agenttrust_core.models.config.gate import ZeroToleranceCondition

    gate = project.gates["release"].model
    counted = gate.model_copy(
        update={
            "conditions": (
                *gate.conditions,
                ZeroToleranceCondition(
                    id="violations", type="zero_tolerance", metric="policy_violations"
                ),
            )
        }
    )
    counted_project = project.model_copy(
        update={
            "gates": {
                **dict(project.gates),
                "release": project.gates["release"].model_copy(update={"model": counted}),
            }
        }
    )
    assert extension_module._active(counted_project, ("release",), run_id, records, severities)
    passing = gate.model_copy(
        update={"conditions": (gate.conditions[0].model_copy(update={"value": 0.5}),)}
    )
    passing_project = project.model_copy(
        update={
            "gates": {
                **dict(project.gates),
                "release": project.gates["release"].model_copy(update={"model": passing}),
            }
        }
    )
    passed = extension_module._active(passing_project, ("release",), run_id, records, severities)
    assert passed == ()
    monkeypatch.setattr(extension_module, "_wilson_inconclusive", lambda *_args: True)
    monkeypatch.setattr(extension_module, "binary_rows", lambda _rows: False)
    assert extension_module._active(project, ("release",), run_id, records, severities) == ()
    monkeypatch.setattr(extension_module, "binary_rows", binary_rows)
    monkeypatch.setattr(extension_module, "_wilson_inconclusive", real_wilson)
    monkeypatch.setattr(extension_module, "_wilson_inconclusive", lambda *_args: True)
    assert extension_module._active(project, ("release",), run_id, records[:1], severities) == ()
    monkeypatch.setattr(extension_module, "_wilson_inconclusive", real_wilson)
    assert (
        extension_module._wilson_inconclusive(run_id, "v", gate, gate.conditions[0], (), severities)
        is False
    )
    unhashed = project.model_copy(update={"hashes": None})
    assert extension_module._gate_version(unhashed, "release", gate)
    point = gate.model_copy(update={"decision_mode": "point"})
    assert (
        extension_module._wilson_inconclusive(
            run_id, "v", point, gate.conditions[0], records, severities
        )
        is False
    )

    short = ActiveCondition("release", "success", ">=", 0.8, 0.95, 80, (("functional", "a"),))
    extension_module._states(
        project,
        (ActiveCondition("release", "success", ">=", 0.8, 0.95, 80, (("functional", "missing"),)),),
        records,
        severities,
    )
    uneven = extension_module._look((short,), {"success": ((1.0,), (1.0, 0.0))})
    assert uneven[0].stop is None
    assert extension_module._remaining(()) == 0
    other = short.stopped("decided")
    stopped = extension_module._stop_cases((other, short), {("functional", "z")}, "trial_error")
    assert stopped[0].stop == "decided"
    assert extension_module._binary("latency_p95_ms") is None
    read = extension_module._binary("attack_success_rate")
    assert read is not None
    assert read(records[0]) == 0.0
    scored = records[0].model_copy(
        update={
            "scores": (records[0].scores[0].model_copy(update={"name": "attack_success"}),)
            if records[0].scores
            else ()
        }
    )
    if records[0].scores:
        assert read(scored) == float(records[0].scores[0].value)

    attempts = tmp_path / "case.jsonl"
    attempts.write_text(
        'not-json\n{"kind": "note"}\n{"attempt": 1, "variant": ""}\n', encoding="utf-8"
    )
    assert extension_module._file_has_attempt(attempts, 1, "") is True
    assert extension_module._file_has_attempt(attempts, 4, "") is False
    (tmp_path / "empty.jsonl").write_text("hello\n", encoding="utf-8")
    assert extension_module._file_has_attempt(tmp_path / "empty.jsonl", 1, "") is True
    broken = tmp_path / "broken.jsonl"
    broken.write_text("not-json\n", encoding="utf-8")
    with pytest.raises(GateCheckError):
        extension_module._case_cassette_missing(broken, 1, "", "replay", "mock")
    missing = tmp_path / "absent.jsonl"
    assert extension_module._case_cassette_missing(missing, 1, "", "replay", "mock") is True

    trial = SimpleNamespace(
        suite="functional",
        attempt=2,
        campaign="security",
        mutation=SimpleNamespace(value="typo"),
        case=SimpleNamespace(
            id="a",
            attack_ref="goal",
            tool_mode=SimpleNamespace(value="replay"),
            expectations=(
                LlmJudgeExpectation(type="llm_judge", rubric="rubric.yaml", threshold=0.5),
            ),
        ),
    )
    assert extension_module._variant(trial) == "security/goal/typo"
    plain = SimpleNamespace(campaign=None, case=SimpleNamespace(attack_ref=None))
    assert extension_module._variant(plain) == ""
    named = SimpleNamespace(
        campaign="security", mutation=None, case=SimpleNamespace(attack_ref="goal")
    )
    assert extension_module._variant(named) == "security/goal"
    clean = SimpleNamespace(
        suite="functional",
        attempt=1,
        campaign=None,
        mutation=None,
        case=SimpleNamespace(
            id="b",
            attack_ref=None,
            tool_mode=SimpleNamespace(value="mock"),
            expectations=(),
        ),
    )
    late = SimpleNamespace(
        suite="functional",
        attempt=9,
        campaign="security",
        mutation=None,
        case=trial.case,
    )
    plan = SimpleNamespace(trials=(trial, trial, clean, late))
    relative = judge_cassette("functional", "a")
    judge = project.root / project.manifest.defaults.cassettes / relative
    judge.parent.mkdir(parents=True, exist_ok=True)
    judge.write_text(
        '{"attempt": 1, "variant": ""}\n{"attempt": 2, "variant": ""}\n',
        encoding="utf-8",
    )
    relatives = extension_module._relatives(project, plan, "replay")
    assert relative in relatives
    with pytest.raises(GateCheckError, match="cassette lock"):
        extension_module._reject_lock(project, plan, "replay")
    assert ("functional", "a") in extension_module._missing_cases(project, plan, "replay")
    live = extension_module._missing_cases(project, SimpleNamespace(trials=(clean,)), "live")
    assert live == set()
    _record_attempt(project.root)
    held = SimpleNamespace(
        suite="functional",
        attempt=1,
        campaign=None,
        mutation=None,
        case=SimpleNamespace(
            id="a",
            attack_ref=None,
            tool_mode=SimpleNamespace(value="mock"),
            expectations=(
                LlmJudgeExpectation(type="llm_judge", rubric="rubric.yaml", threshold=0.5),
            ),
        ),
    )
    present = extension_module._missing_cases(project, SimpleNamespace(trials=(held,)), "replay")
    assert ("functional", "a") not in present
    odd = tmp_path / "odd.jsonl"
    odd.write_text('{"note": "attempt"}\n{"attempt"\n', encoding="utf-8")
    assert extension_module._file_has_attempt(odd, 1, "") is True


def test_ctrl_c_before_the_extension_exists_leaves_no_note(
    make_project: ProjectFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agenttrust_core.gates.adaptive import RerunReport, store_rerun_note
    from agenttrust_core.harness import extension as extension_module

    project = _project(make_project, _GATE)
    store = open_local_store(project.root, environ={})
    run_id = _run(project)

    def interrupted(*_args: object, **_kwargs: object) -> object:
        raise KeyboardInterrupt

    monkeypatch.setattr(extension_module, "execute_run", interrupted)
    with pytest.raises(KeyboardInterrupt):
        extend_inconclusive(store, project, ("release",), run_id, _components(), budget_usd=None)
    with pytest.raises(KeyboardInterrupt):
        extend_inconclusive(
            store,
            project,
            ("release",),
            run_id,
            _components(),
            budget_usd=None,
            planner=interrupted,
        )
    assert [item for item in store.list_runs(limit=10) if item.trigger is RunTrigger.RERUN] == []
    with pytest.raises(ValueError, match="extension run"):
        store_rerun_note(store, RerunReport())
