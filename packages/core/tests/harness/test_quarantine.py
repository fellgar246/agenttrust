"""The project quarantine follows versioned run evidence and scopes gate conditions."""

from __future__ import annotations

import os
import stat
from functools import partial
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run
from project_files import MANIFEST, ProjectFactory
from store_records import OTHER_AGENT_HASH, later

from agenttrust_core.config import LoadOptions, load_project, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import ConfigError
from agenttrust_core.gates import (
    GateOptions,
    check_gate,
    render_gate_junit,
    render_summary,
    render_text,
)
from agenttrust_core.gates.digest import inputs_digest
from agenttrust_core.harness.extension import extend_inconclusive
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.planning import CaseFilter
from agenttrust_core.harness.quarantine import update_quarantine
from agenttrust_core.harness.runner import RunOptions, execute_run
from agenttrust_core.models.domain import RunManifest, Score
from agenttrust_core.models.domain.run import RunSelection
from agenttrust_core.models.enums import (
    ConditionOutcome,
    RunStatus,
    RunStopReason,
    RunTrigger,
    Severity,
    TrialStatus,
)
from agenttrust_core.models.execution import AgentInvocation
from agenttrust_core.reporting.build import build_report
from agenttrust_core.reporting.html import render_html
from agenttrust_core.reporting.json_report import render_json
from agenttrust_core.store import BlobResultStore, open_local_store
from agenttrust_core.testing.fakes import (
    FakeEvaluator,
    FakeSandboxBackend,
    NoPolicies,
    ScriptedAgent,
    ToolCall,
)

_QUALITY = """\
version: 1
gate: release
on_fail: block
decision_mode: point
conditions:
  - {id: success, metric: task_success_rate, op: '>=', value: 0.9}
  - {id: inclusive, metric: task_success_rate, type: zero_tolerance}
"""
_GOOD = ScriptedAgent(tool_calls=(ToolCall("lookup_order", {"order_id": "42"}),))
_BAD = ScriptedAgent()
_FAILED = TrialStatus.FAILED
_PASSED = TrialStatus.PASSED
_LOAD = LoadOptions(environ={}, dotenv=False)
_BOOTSTRAP = _LOAD.model_copy(update={"allow_missing_quarantine": True})


def _case(case: str, severity: str = "medium", repeat: int = 1) -> str:
    return f"""\
  - id: {case}
    repeat: {repeat}
    severity: {severity}
    input: {{messages: [{{role: user, content: {case}}}]}}
    tools: {{mocks: {{lookup_order: [{{return: {{ok: true}}}}]}}}}
    expectations: [{{type: tool_called, tool: lookup_order}}]
"""


def _project(
    make_project: ProjectFactory, *, cases: str = "", gate: str = _QUALITY
) -> LoadedProject:
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST
            + """\
sandbox: {profile: standard}
suites: [suites/functional.yaml]
gates: [gates/release.yaml]
quarantine: quarantine.yaml
""",
            "suites/functional.yaml": "version: 1\nsuite: functional\ncases:\n"
            + (cases or _case("flaky")),
            "gates/release.yaml": gate,
        }
    )
    return load_project_or_raise(root, _BOOTSTRAP)


def _execute(
    project: LoadedProject, store: BlobResultStore, *, passed: bool, cases: tuple[str, ...] = ()
) -> RunManifest:
    def script(invocation: AgentInvocation) -> ScriptedAgent:
        return _BAD if invocation.input.messages[0].content == "flaky" and not passed else _GOOD

    return execute_run(
        project,
        store,
        HarnessComponents(
            sandbox=FakeSandboxBackend(script), evaluator=FakeEvaluator(), policies=NoPolicies()
        ),
        RunOptions(seed=7, concurrency=1, filter=CaseFilter(cases=frozenset(cases))),
    )


@pytest.mark.parametrize("severity", [Severity.MEDIUM, Severity.CRITICAL])
def test_flaky_case_is_quarantined_and_not_blocking(
    make_project: ProjectFactory, severity: Severity
) -> None:
    gate = _QUALITY.replace(
        "  - {id: inclusive, metric: task_success_rate, type: zero_tolerance}\n", ""
    )
    project = _project(
        make_project, cases=_case("flaky", severity.value) + _case("steady"), gate=gate
    )
    store = open_local_store(project.root, environ={})
    history = [_execute(project, store, passed=passed) for passed in (True, False, True)]
    pre_quarantine = check_gate(store, project, "release", history[1].run.id)
    assert pre_quarantine.blocked

    state, added, removed = update_quarantine(project, store)
    assert added == state.entries
    assert not removed
    (entry,) = added
    assert entry.case_id == "flaky"
    assert [item.success_rate for item in entry.evidence] == [1, 0, 1]
    loaded = load_project_or_raise(project.root, _LOAD)
    current = _execute(loaded, store, passed=False)
    assert current.run.quarantine == (entry,)
    assert current.run.metrics["task_success_rate"].value == 0.5

    report = build_report(store, current.run.id)
    (case,) = report.quarantined_cases
    assert (case.suite, case.case_id, case.since, case.success_rate) == (
        "functional",
        "flaky",
        entry.since,
        0,
    )
    assert b"Quarantined cases" in render_html(report)
    assert b'"quarantined_cases": [' in render_json(report)
    decision = check_gate(store, loaded, "release", current.run.id)
    (result,) = decision.conditions
    if severity is Severity.CRITICAL:
        assert decision.blocked
        assert result.observed == 0.5
        assert result.quarantined_cases_excluded == 0
    else:
        assert not decision.blocked
        assert result.observed == 1
        assert result.quarantined_cases_excluded == 1
        assert decision.quarantine_exclusions[0].case_id == "flaky"
        for output in (render_text, render_summary, render_gate_junit):
            assert "functional/flaky" in output(decision)

    without_case = _execute(loaded, store, passed=False, cases=("steady",))
    assert not build_report(store, without_case.run.id).quarantined_cases

    # Rewriting the project state affects only later runs.
    (project.root / "quarantine.yaml").write_text("version: 1\nentries: []\n", encoding="utf-8")
    empty = load_project_or_raise(project.root, _LOAD)
    assert (
        check_gate(store, empty, "release", current.run.id).inputs_digest == decision.inputs_digest
    )
    assert build_report(store, current.run.id).quarantined_cases == (case,)
    assert not build_report(store, history[1].run.id).quarantined_cases


def _write_history(
    project: LoadedProject,
    store: BlobResultStore,
    minute: int,
    statuses: tuple[TrialStatus, ...],
    *,
    project_name: str = "demo",
    agent_hash: str | None = None,
    trigger: RunTrigger = RunTrigger.LOCAL,
    status: RunStatus = RunStatus.COMPLETED,
    stopped: bool = False,
    selection: RunSelection | None = None,
    cassettes_lock: str | None = None,
    campaign: bool = False,
    case: str = "flaky",
) -> str:
    manifest, records = make_run(
        tuple(
            TrialSpec(case, suite="functional", attempt=i, status=trial_status)
            for i, trial_status in enumerate(statuses, 1)
        ),
        started_at=later(minute),
        status=status,
        project=project_name,
    )
    assert project.hashes is not None
    agent = manifest.agent_version.model_copy(
        update={"config_hash": agent_hash or project.hashes.agent}
    )
    run = manifest.run.model_copy(
        update={
            "trigger": trigger,
            "extends": manifest.run.id if trigger is RunTrigger.RERUN else None,
            "stop_reason": RunStopReason.BUDGET if stopped else None,
            "selection": selection,
            "cassettes_lock": cassettes_lock,
        }
    )
    store.create_run(manifest.model_copy(update={"run": run, "agent_version": agent}))
    for record in records:
        if campaign:
            record = record.model_copy(
                update={
                    "trial": record.trial.model_copy(
                        update={"campaign": "fixture", "attack_id": "ATK-FIXTURE"}
                    )
                }
            )
        store.write_trial(run.id, record)
    return run.id


@pytest.mark.parametrize("invert", [False, True])
def test_run_boundaries_and_stable_exit(make_project: ProjectFactory, invert: bool) -> None:
    project = _project(make_project)
    store = open_local_store(project.root, environ={})
    common, rare = (_PASSED, _FAILED) if invert else (_FAILED, _PASSED)
    # One rare result in eleven trials stays outside the band, so nothing enters.
    for i, statuses in enumerate([(common,) * 10 + (rare,), (common,), (common,)], 20):
        _write_history(project, store, i, statuses, case="steady")
    # One rare result in ten trials is on the boundary of the band, so the case enters.
    window = [(common,) * 9 + (rare,), (common,), (common,)]
    for i, statuses in enumerate(window):
        _write_history(project, store, i, statuses)
    active, added, _ = update_quarantine(project, store)
    assert [entry.case_id for entry in added] == ["flaky"]
    passed = 11 if invert else 1
    assert added[0].reason.startswith(f"A run had a success rate from 10% to 90% ({passed}/12 ")
    root = project.root
    path = root / "quarantine.yaml"
    first_bytes = path.read_bytes()
    umask = os.umask(0)
    os.umask(umask)
    assert stat.S_IMODE(path.stat().st_mode) == 0o644 & ~umask
    header, body = first_bytes.decode().split("entries:\n")
    path.write_text(f"{header}entries:\n{body}{body}", encoding="utf-8")
    duplicate = load_project(root, _LOAD)
    assert duplicate.project is None
    assert any("must be unique" in issue.message for issue in duplicate.issues)
    path.write_bytes(first_bytes)
    loaded = load_project_or_raise(root, _LOAD)
    assert loaded.quarantine is not None
    assert loaded.quarantine.model == active
    assert update_quarantine(loaded, store) == (active, (), ())
    assert path.read_bytes() == first_bytes
    path.unlink()
    update_quarantine(project, store)
    assert path.read_bytes() == first_bytes

    # A gap skips the case. A rate on the boundary breaks the stability streak.
    for i, statuses in enumerate(((common,), (common,) * 9 + (rare,), (common,), (), (common,)), 3):
        _write_history(project, store, i, statuses)
    assert update_quarantine(loaded, store) == (active, (), ())
    _write_history(project, store, 8, (common,))
    after, added, removed = update_quarantine(loaded, store)
    assert not after.entries
    assert not added
    assert removed == active.entries
    assert not update_quarantine(load_project_or_raise(root, _LOAD), store)[0].entries


@pytest.mark.parametrize(
    ("outcomes", "enters"),
    [
        ((_PASSED, _PASSED, _FAILED), False),
        ((_FAILED, _FAILED, _PASSED), False),
        ((_PASSED, _FAILED, _PASSED), True),
        ((_FAILED, _PASSED, _FAILED), True),
    ],
    ids=["regression", "fix", "pass-fail-pass", "fail-pass-fail"],
)
def test_one_change_of_direction_is_not_unstable(
    make_project: ProjectFactory, outcomes: tuple[TrialStatus, ...], enters: bool
) -> None:
    project = _project(make_project)
    store = open_local_store(project.root, environ={})
    for i, outcome in enumerate(outcomes):
        _write_history(project, store, i, (outcome,))
    state, _, _ = update_quarantine(project, store)
    assert bool(state.entries) is enters
    if enters:
        assert state.entries[0].reason.startswith("Results alternated between passing and failing")


def test_only_eligible_observations_count(make_project: ProjectFactory) -> None:
    project = _project(make_project)
    store = open_local_store(project.root, environ={})
    first = _write_history(project, store, 0, (_PASSED,))
    _write_history(project, store, 1, (_FAILED,), agent_hash=OTHER_AGENT_HASH)
    _write_history(project, store, 2, (_FAILED,), project_name="another-project")
    _write_history(project, store, 3, (_FAILED,), trigger=RunTrigger.BASELINE)
    _write_history(project, store, 4, (_FAILED,), trigger=RunTrigger.RERUN)
    _write_history(project, store, 5, (_FAILED,), stopped=True)
    _write_history(project, store, 6, (_FAILED,), selection=RunSelection(model_mode="replay"))
    _write_history(project, store, 7, (_PASSED,), case="different")
    _write_history(project, store, 8, (TrialStatus.ERROR,))
    _write_history(project, store, 9, (_FAILED,), status=RunStatus.CANCELLED)
    _write_history(project, store, 10, (_FAILED,), campaign=True)
    _write_history(project, store, 11, (_FAILED,), cassettes_lock="sha256:" + "a" * 64)
    second = _write_history(project, store, 12, (_FAILED,))
    assert not update_quarantine(project, store)[0].entries
    third = _write_history(project, store, 13, (_PASSED,))
    state, _, _ = update_quarantine(load_project_or_raise(project.root, _LOAD), store)
    assert [e.run_id for e in state.entries[0].evidence] == [first, second, third]
    path = project.root / "agenttrust.yaml"
    path.write_text(path.read_text().replace("small-model", "new-model"), encoding="utf-8")
    other = load_project_or_raise(project.root, _LOAD)
    assert update_quarantine(other, store) == (state, (), ())
    assert not _execute(other, store, passed=False).run.quarantine


def test_invalid_file_reports_config_diagnostics(
    make_project: ProjectFactory, tmp_path: Path
) -> None:
    project = _project(make_project)
    root = project.root
    store = open_local_store(root, environ={})
    missing = load_project(root, _LOAD)
    assert missing.project is None
    assert any(
        issue.path == "quarantine" and "does not exist" in issue.message for issue in missing.issues
    )
    path = root / "quarantine.yaml"
    path.write_text("version: 1\nentries: [broken]\n", encoding="utf-8")
    invalid = load_project(root, _BOOTSTRAP)
    assert invalid.project is None
    assert [(issue.file, issue.path) for issue in invalid.issues] == [
        ("quarantine.yaml", "entries[0]")
    ]
    path.unlink()
    outside = tmp_path / "outside-quarantine.yaml"
    outside.write_text("version: 1\nentries: []\n", encoding="utf-8")
    path.symlink_to(outside)
    assert load_project(root, _BOOTSTRAP).project is None
    with pytest.raises(ConfigError, match="inside the project"):
        update_quarantine(project, store)
    wrong = project.model_copy(
        update={"manifest": project.manifest.model_copy(update={"quarantine": None})}
    )
    with pytest.raises(ConfigError, match="quarantine path"):
        update_quarantine(wrong, store)


def test_quarantine_only_skips_quality_and_preserves_security(make_project: ProjectFactory) -> None:
    project = _project(make_project)
    store = open_local_store(project.root, environ={})
    for passed in (True, False, True):
        _execute(project, store, passed=passed)
    update_quarantine(project, store)
    loaded = load_project_or_raise(project.root, _LOAD)
    candidate = _execute(loaded, store, passed=True)
    decision = check_gate(store, loaded, "release", candidate.run.id)
    quality, zero_tolerance = decision.conditions
    assert quality.outcome is ConditionOutcome.SKIPPED
    assert quality.reason == "all matching cases are quarantined"
    assert decision.quarantine_exclusions[0].case_id == "flaky"
    assert zero_tolerance.outcome is ConditionOutcome.FAIL
    assert zero_tolerance.quarantined_cases_excluded == 0
    assert decision.blocked


def test_paired_baseline_excludes_both_sides(make_project: ProjectFactory) -> None:
    gate = """\
version: 1
gate: release
baseline_mode: stored
baseline: tag:unused
decision_mode: point
conditions:
  - id: paired
    compare: baseline
    metric: task_success_rate
    max_regression: 0
"""
    project = _project(make_project, cases=_case("flaky") + _case("steady"), gate=gate)
    store = open_local_store(project.root, environ={})
    base = _execute(project, store, passed=True)
    _execute(project, store, passed=False)
    _execute(project, store, passed=True)
    update_quarantine(project, store)
    loaded = load_project_or_raise(project.root, _LOAD)
    candidate = _execute(loaded, store, passed=False)
    options = GateOptions(resamples=10, permutations=10)
    decision = check_gate(
        store, loaded, "release", candidate.run.id, options, baseline_run_id=base.run.id
    )
    (condition,) = decision.conditions
    assert condition.observed == 0
    assert condition.n == 1
    assert condition.quarantined_cases_excluded == 1
    assert condition.outcome is ConditionOutcome.PASS
    base_case = _execute(loaded, store, passed=True, cases=("flaky",))
    only_case = _execute(loaded, store, passed=True, cases=("flaky",))
    skipped = check_gate(
        store, loaded, "release", only_case.run.id, options, baseline_run_id=base_case.run.id
    )
    assert skipped.conditions[0].outcome is ConditionOutcome.SKIPPED
    assert skipped.conditions[0].reason == "all matching cases are quarantined"
    assert not skipped.blocked

    # An older baseline's quarantine cannot suppress a case the candidate released.
    candidate_after_release = _execute(project, store, passed=False)
    after_release = check_gate(
        store,
        loaded,
        "release",
        candidate_after_release.run.id,
        options,
        baseline_run_id=base_case.run.id,
    )
    assert after_release.conditions[0].observed == 1
    assert not after_release.quarantine_exclusions

    # The baseline's declared critical severity protects the pair.
    suite_path = loaded.root / "suites/functional.yaml"
    suite_path.write_text(
        "version: 1\nsuite: functional\ncases:\n" + _case("flaky", "critical") + _case("steady")
    )
    critical = load_project_or_raise(loaded.root, _LOAD)
    critical_base = _execute(critical, store, passed=True)
    protected = check_gate(
        store, loaded, "release", candidate.run.id, options, baseline_run_id=critical_base.run.id
    )
    assert protected.conditions[0].observed == 0.5
    assert protected.conditions[0].quarantined_cases_excluded == 0

    digest = partial(
        inputs_digest,
        run_id=candidate.run.id,
        baseline_run_id=None,
        experiment_id=None,
        gate_version=decision.gate_version,
        agent_config_hash=candidate.agent_version.config_hash,
        suites={},
        policy_sets={},
    )
    original = digest(quarantine=candidate.run.quarantine)
    assert original != digest()


def test_adaptive_rerun_uses_the_same_quarantine(make_project: ProjectFactory) -> None:
    gate = """\
version: 1
gate: release
on_inconclusive: {action: rerun, max_extra_trials: 12}
conditions:
  - {id: success, metric: task_success_rate, op: '>=', value: 0.9}
"""
    project = _project(
        make_project, cases=_case("flaky") + _case("steady") + _case("other"), gate=gate
    )
    store = open_local_store(project.root, environ={})
    for passed in (True, False, True):
        _execute(project, store, passed=passed)
    update_quarantine(project, store)
    loaded = load_project_or_raise(project.root, _LOAD)
    base = _execute(loaded, store, passed=False)
    path = project.root / "quarantine.yaml"
    path.write_text("version: 1\nentries: []\n", encoding="utf-8")
    current = load_project_or_raise(project.root, _LOAD)
    components = HarnessComponents(
        sandbox=FakeSandboxBackend(_GOOD), evaluator=FakeEvaluator(), policies=NoPolicies()
    )
    rerun = extend_inconclusive(
        store, current, ("release",), base.run.id, components, budget_usd=None
    )
    assert rerun.extension_run_id is not None
    assert store.get_run(rerun.extension_run_id).run.quarantine == base.run.quarantine
    trials = tuple(store.iter_trials(rerun.extension_run_id))
    assert {record.trial.test_case_id for record in trials} == {"steady", "other"}
    decision = check_gate(store, current, "release", base.run.id)
    assert decision.conditions[0].observed == 1
    assert decision.conditions[0].quarantined_cases_excluded == 1
    assert decision.conditions[0].n == 2 + len(trials)


def test_security_condition_keeps_cases_but_cannot_rerun_them(
    make_project: ProjectFactory,
) -> None:
    gate = """\
version: 1
gate: release
conditions:
  - {id: score, metric: false_refusal_rate, op: '<=', value: 0.5}
  - {id: policy, metric: policy_violations, severity: critical, type: zero_tolerance}
"""
    project = _project(make_project, cases=_case("flaky") + _case("steady"), gate=gate)
    store = open_local_store(project.root, environ={})
    for passed in (True, False, True):
        _execute(project, store, passed=passed)
    update_quarantine(project, store)
    loaded = load_project_or_raise(project.root, _LOAD)
    assert loaded.quarantine is not None
    assert loaded.hashes is not None
    candidate, records = make_run(
        (
            TrialSpec("flaky", suite="functional", violations=(Severity.CRITICAL,)),
            TrialSpec("steady", suite="functional"),
        )
    )
    run = candidate.run.model_copy(
        update={
            "quarantine": loaded.quarantine.model.entries,
            "selection": RunSelection(),
        }
    )
    agent = candidate.agent_version.model_copy(update={"config_hash": loaded.hashes.agent})
    store.create_run(candidate.model_copy(update={"run": run, "agent_version": agent}))
    for i, record in enumerate(records):
        score = Score(
            trial_id=record.trial.id,
            evaluator_id="test",
            evaluator_version="1",
            name="false_refusal_rate",
            value=float(i),
            passed=None,
        )
        store.write_trial(run.id, record.model_copy(update={"scores": (score,)}))
    rerun = extend_inconclusive(store, loaded, ("release",), run.id, budget_usd=None)
    assert rerun.extension_run_id is None
    assert rerun.conditions[0].stop == "quarantine_conflict"
    decision = check_gate(store, loaded, "release", run.id, GateOptions(rerun=rerun))
    score_result, policy_result = decision.conditions
    assert score_result.n == 2
    assert score_result.outcome is ConditionOutcome.INCONCLUSIVE
    assert score_result.rerun_stop == "quarantine_conflict"
    assert "a complete rerun would include quarantined cases" in render_text(decision)
    assert policy_result.outcome is ConditionOutcome.FAIL
    assert policy_result.observed == 1
    assert not decision.quarantine_exclusions
