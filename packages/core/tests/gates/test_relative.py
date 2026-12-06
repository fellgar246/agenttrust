"""Conditions that compare a run with its baseline."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from builders import project_for
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.errors import GateCheckError
from agenttrust_core.gates import GateOptions, check_gate, relative
from agenttrust_core.models.config.gate import BaselineCondition, GateFile, ThresholdCondition
from agenttrust_core.models.domain import RunManifest, TrialRecord
from agenttrust_core.models.enums import (
    ConditionOutcome,
    GateResult,
    RunStatus,
    Severity,
    TrialStatus,
)
from agenttrust_core.store.blob import BlobResultStore

_FAST = GateOptions(resamples=40, permutations=40)
_OLD = datetime(2026, 1, 1, tzinfo=UTC)
_NEW = _OLD + timedelta(days=30)


def _cases(status: TrialStatus, suite: str = "smoke", count: int = 4) -> tuple[TrialSpec, ...]:
    return tuple(
        TrialSpec(f"{suite}-{index}", suite=suite, status=status) for index in range(count)
    )


def _condition(
    metric: str = "task_success_rate",
    *,
    max_regression: float = 0.03,
    on_not_significant: str = "warn",
    **kwargs: object,
) -> BaselineCondition:
    fields: dict[str, object] = {
        "id": "regression",
        "metric": metric,
        "compare": "baseline",
        "max_regression": max_regression,
        "on_not_significant": on_not_significant,
    }
    fields.update(kwargs)
    return BaselineCondition.model_validate(fields)


def _gate(*conditions: BaselineCondition, **kwargs: object) -> GateFile:
    fields: dict[str, object] = {
        "version": 1,
        "gate": "production",
        "baseline": "run:run_" + "0" * 26,
        "baseline_mode": "stored",
        "conditions": conditions or (_condition(),),
    }
    fields.update(kwargs)
    return GateFile.model_validate(fields)


def test_a_drop_in_success_is_a_regression_and_an_improvement_is_not(tmp_path: Path) -> None:
    baseline, baseline_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    regressed, regressed_trials = make_run(_cases(TrialStatus.FAILED), started_at=_NEW)
    improved_base, improved_base_trials = make_run(_cases(TrialStatus.FAILED), started_at=_NEW)
    improved, improved_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    store = persist(
        tmp_path,
        (baseline, baseline_trials),
        (regressed, regressed_trials),
        (improved_base, improved_base_trials),
        (improved, improved_trials),
    )
    gate = _gate(_condition(), baseline=f"run:{baseline.run.id}")
    project = project_for(gate)
    drop = check_gate(store, project, "production", regressed.run.id, _FAST)
    assert drop.result is GateResult.FAIL
    assert drop.blocked is True
    assert drop.experiment_id is not None
    assert drop.baseline_run_id == baseline.run.id
    assert drop.conditions[0].observed == pytest.approx(1)
    assert drop.conditions[0].expected == "regression <= 0.03"
    assert f"experiment:{drop.experiment_id}" in drop.conditions[0].evidence_refs
    stored = store.get_experiment(drop.experiment_id)
    assert stored.baseline_run_id == baseline.run.id

    gain_gate = _gate(_condition(), baseline=f"run:{improved_base.run.id}")
    gain = check_gate(store, project_for(gain_gate), "production", improved.run.id, _FAST)
    assert gain.conditions[0].outcome is ConditionOutcome.PASS
    assert gain.conditions[0].observed == pytest.approx(-1)


def test_the_same_check_reuses_the_experiment(tmp_path: Path) -> None:
    baseline, baseline_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    candidate, candidate_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    store = persist(tmp_path, (baseline, baseline_trials), (candidate, candidate_trials))
    gate = _gate(baseline=f"run:{baseline.run.id}")
    project = project_for(gate)
    first = check_gate(store, project, "production", candidate.run.id, _FAST)
    second = check_gate(store, project, "production", candidate.run.id, _FAST)
    assert first.experiment_id == second.experiment_id
    assert first.model_dump(exclude={"id", "created_at"}) == second.model_dump(
        exclude={"id", "created_at"}
    )
    assert len(store.list_experiments()) == 1


def test_a_suite_filter_ignores_a_regression_in_another_suite(tmp_path: Path) -> None:
    baseline_specs = _cases(TrialStatus.PASSED, "smoke") + _cases(TrialStatus.PASSED, "other")
    candidate_specs = _cases(TrialStatus.PASSED, "smoke") + _cases(TrialStatus.FAILED, "other")
    baseline, baseline_trials = make_run(baseline_specs, started_at=_NEW)
    candidate, candidate_trials = make_run(candidate_specs, started_at=_NEW)
    store = persist(tmp_path, (baseline, baseline_trials), (candidate, candidate_trials))
    gate = _gate(
        _condition(suite="smoke", id="smoke"),
        _condition(id="overall"),
        baseline=f"run:{baseline.run.id}",
    )
    decision = check_gate(store, project_for(gate), "production", candidate.run.id, _FAST)
    by_id = {condition.id: condition for condition in decision.conditions}
    assert by_id["smoke"].outcome is ConditionOutcome.PASS
    assert by_id["smoke"].observed == pytest.approx(0)
    assert by_id["overall"].observed == pytest.approx(0.5)
    assert by_id["overall"].outcome is not ConditionOutcome.PASS


def test_a_stored_baseline_that_is_old_warns_and_a_fresh_one_does_not(tmp_path: Path) -> None:
    baseline, baseline_trials = make_run(_cases(TrialStatus.PASSED), started_at=_OLD)
    candidate, candidate_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    store = persist(tmp_path, (baseline, baseline_trials), (candidate, candidate_trials))
    stored = _gate(baseline=f"run:{baseline.run.id}", max_baseline_age_days=7)
    decision = check_gate(store, project_for(stored), "production", candidate.run.id, _FAST)
    assert decision.conditions[0].outcome is ConditionOutcome.PASS
    assert decision.result is GateResult.WARN
    assert decision.blocked is False
    assert any(warning.startswith("baseline is ") for warning in decision.warnings)

    fresh = _gate(baseline=f"run:{baseline.run.id}", baseline_mode="fresh")
    with pytest.raises(GateCheckError, match="fresh baseline"):
        check_gate(store, project_for(fresh), "production", candidate.run.id, _FAST)
    checked = check_gate(
        store,
        project_for(fresh),
        "production",
        candidate.run.id,
        _FAST,
        baseline_run_id=baseline.run.id,
    )
    assert checked.warnings == ()
    assert checked.result is GateResult.PASS


def test_a_gate_warns_when_cassette_locks_differ(tmp_path: Path) -> None:
    first = "sha256:" + "ab" * 32
    second = "sha256:" + "cd" * 32
    baseline, baseline_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    candidate, candidate_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    baseline = baseline.model_copy(
        update={"run": baseline.run.model_copy(update={"cassettes_lock": first})}
    )
    candidate = candidate.model_copy(
        update={"run": candidate.run.model_copy(update={"cassettes_lock": second})}
    )
    store = persist(tmp_path, (baseline, baseline_trials), (candidate, candidate_trials))
    project = project_for(_gate(baseline=f"run:{baseline.run.id}"))
    decision = check_gate(store, project, "production", candidate.run.id, _FAST)
    assert "baseline and candidate replayed different cassettes" in decision.warnings

    plain, plain_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    store = persist(tmp_path / "one", (baseline, baseline_trials), (plain, plain_trials))
    project = project_for(_gate(baseline=f"run:{baseline.run.id}"))
    one = check_gate(store, project, "production", plain.run.id, _FAST)
    assert "only one of baseline and candidate replayed from cassettes" in one.warnings


def test_a_plugin_metric_without_a_direction_cannot_use_a_baseline(tmp_path: Path) -> None:
    baseline, baseline_trials = make_run(_cases(TrialStatus.PASSED))
    candidate, candidate_trials = make_run(_cases(TrialStatus.PASSED))
    store = persist(tmp_path, (baseline, baseline_trials), (candidate, candidate_trials))
    gate = _gate(_condition("x-toxicity"), baseline=f"run:{baseline.run.id}")
    with pytest.raises(GateCheckError, match="no declared direction"):
        check_gate(store, project_for(gate), "production", candidate.run.id, _FAST)


def test_runs_that_share_no_case_cannot_be_compared(tmp_path: Path) -> None:
    baseline, baseline_trials = make_run(_cases(TrialStatus.PASSED, "smoke"))
    candidate, candidate_trials = make_run(_cases(TrialStatus.PASSED, "other"))
    store = persist(tmp_path, (baseline, baseline_trials), (candidate, candidate_trials))
    gate = _gate(baseline=f"run:{baseline.run.id}")
    with pytest.raises(GateCheckError, match="no paired cases"):
        check_gate(store, project_for(gate), "production", candidate.run.id, _FAST)


def _pair(
    tmp_path: Path,
    baseline_specs: tuple[TrialSpec, ...] | None = None,
    candidate_specs: tuple[TrialSpec, ...] | None = None,
    **baseline_run: object,
) -> tuple[BlobResultStore, RunManifest, RunManifest]:
    baseline, baseline_trials = make_run(
        baseline_specs or _cases(TrialStatus.PASSED), started_at=_NEW, **baseline_run
    )
    candidate, candidate_trials = make_run(
        candidate_specs or _cases(TrialStatus.PASSED), started_at=_NEW
    )
    store = persist(tmp_path, (baseline, baseline_trials), (candidate, candidate_trials))
    return store, baseline, candidate


def test_a_run_cannot_be_its_own_baseline(tmp_path: Path) -> None:
    store, _baseline, candidate = _pair(tmp_path)
    gate = _gate(baseline=f"run:{candidate.run.id}")
    with pytest.raises(GateCheckError, match="compared with itself"):
        check_gate(store, project_for(gate), "production", candidate.run.id, _FAST)


def test_a_stored_baseline_must_resolve(tmp_path: Path) -> None:
    store, _baseline, candidate = _pair(tmp_path)
    tagged = _gate(baseline="tag:missing")
    with pytest.raises(GateCheckError, match="tag 'missing' is not set"):
        check_gate(store, project_for(tagged), "production", candidate.run.id, _FAST)
    # Validation requires a baseline; a gate built without it still fails cleanly.
    unset = _gate().model_copy(update={"baseline": None})
    with pytest.raises(GateCheckError, match="the gate sets no baseline"):
        relative.prepare_baseline(
            store,
            unset,
            candidate,
            (),
            baseline_ref=None,
            baseline_run_id=None,
            resamples=40,
            permutations=40,
        )


def test_a_baseline_that_did_not_complete_is_rejected(tmp_path: Path) -> None:
    store, baseline, candidate = _pair(tmp_path, status=RunStatus.FAILED)
    gate = _gate(baseline=f"run:{baseline.run.id}")
    with pytest.raises(GateCheckError, match="only a completed run can be a baseline"):
        check_gate(store, project_for(gate), "production", candidate.run.id, _FAST)


def test_a_stored_gate_uses_a_baseline_id_given_by_the_caller(tmp_path: Path) -> None:
    store, baseline, candidate = _pair(tmp_path)
    gate = _gate()  # names a run that is not in the store
    decision = check_gate(
        store,
        project_for(gate),
        "production",
        candidate.run.id,
        _FAST,
        baseline_run_id=baseline.run.id,
    )
    assert decision.baseline_run_id == baseline.run.id


def test_absolute_conditions_and_mixed_significances_share_one_comparison(
    tmp_path: Path,
) -> None:
    store, baseline, candidate = _pair(tmp_path)
    absolute = ThresholdCondition(id="rate", metric="task_success_rate", op=">=", value=0)
    gate = _gate(
        _condition(id="strict", significance=0.05),
        _condition(id="loose", significance=0.1),
        baseline=f"run:{baseline.run.id}",
    )
    gate = gate.model_copy(update={"conditions": (*gate.conditions, absolute)})
    decision = check_gate(store, project_for(gate), "production", candidate.run.id, _FAST)
    assert decision.experiment_id is not None
    assert store.get_experiment(decision.experiment_id).confidence == pytest.approx(0.95)
    assert [condition.outcome for condition in decision.conditions] == [ConditionOutcome.PASS] * 3


def test_an_experiment_is_reused_only_for_the_same_pair_and_settings(tmp_path: Path) -> None:
    baseline, baseline_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    first, first_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    second, second_trials = make_run(_cases(TrialStatus.PASSED), started_at=_NEW)
    store = persist(
        tmp_path,
        (baseline, baseline_trials),
        (first, first_trials),
        (second, second_trials),
    )
    gate = _gate(baseline=f"run:{baseline.run.id}")
    project = project_for(gate)
    ids = {
        check_gate(store, project, "production", first.run.id, _FAST).experiment_id,
        check_gate(store, project, "production", second.run.id, _FAST).experiment_id,
        check_gate(
            store, project, "production", second.run.id, GateOptions(resamples=41, permutations=40)
        ).experiment_id,
        check_gate(
            store,
            project_for(_gate(_condition(significance=0.1), baseline=f"run:{baseline.run.id}")),
            "production",
            second.run.id,
            _FAST,
        ).experiment_id,
    }
    assert len(ids) == 4
    assert len(store.list_experiments()) == 4


def test_filters_that_match_no_paired_case_skip_the_condition(tmp_path: Path) -> None:
    store, baseline, candidate = _pair(tmp_path)
    gate = _gate(
        _condition(id="suite", suite="missing"),
        _condition(id="critical", case_severity=Severity.CRITICAL),
        _condition(id="medium", case_severity=Severity.MEDIUM),
        _condition(id="campaign", campaign="attacks"),
        baseline=f"run:{baseline.run.id}",
    )
    decision = check_gate(store, project_for(gate), "production", candidate.run.id, _FAST)
    by_id = {condition.id: condition for condition in decision.conditions}
    for skipped in ("suite", "critical", "campaign"):
        assert by_id[skipped].outcome is ConditionOutcome.SKIPPED
        assert by_id[skipped].reason == "no data for task_success_rate in this run"
    assert by_id["medium"].outcome is ConditionOutcome.PASS


def test_a_campaign_filter_keeps_the_cases_recorded_for_that_campaign(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    baseline_specs = _cases(TrialStatus.PASSED)
    candidate_specs = (
        TrialSpec("smoke-0", status=TrialStatus.FAILED),
        *_cases(TrialStatus.PASSED)[1:],
    )
    store, baseline, candidate = _pair(tmp_path, baseline_specs, candidate_specs)

    def campaign(record: TrialRecord) -> str | None:
        return "attacks" if record.trial.test_case_id == "smoke-0" else None

    monkeypatch.setattr(relative, "recorded_campaign", campaign)
    gate = _gate(
        _condition(id="campaign", campaign="attacks"),
        _condition(id="other", campaign="other"),
        baseline=f"run:{baseline.run.id}",
    )
    decision = check_gate(store, project_for(gate), "production", candidate.run.id, _FAST)
    by_id = {condition.id: condition for condition in decision.conditions}
    assert by_id["campaign"].observed == pytest.approx(1)
    assert by_id["other"].outcome is ConditionOutcome.SKIPPED


def test_violations_of_one_severity_compare_that_severity_and_an_absent_one_is_zero(
    tmp_path: Path,
) -> None:
    baseline_specs = _cases(TrialStatus.PASSED)
    candidate_specs = tuple(
        TrialSpec(f"smoke-{index}", violations=(Severity.LOW,)) for index in range(4)
    )
    store, baseline, candidate = _pair(tmp_path, baseline_specs, candidate_specs)
    gate = _gate(
        _condition("policy_violations", id="low", severity=Severity.LOW, max_regression=0),
        _condition("policy_violations", id="critical", severity=Severity.CRITICAL),
        _condition("findings", id="findings", severity=Severity.CRITICAL),
        _condition("latency_p95_ms", id="latency", max_regression=5),
        baseline=f"run:{baseline.run.id}",
    )
    decision = check_gate(store, project_for(gate), "production", candidate.run.id, _FAST)
    by_id = {condition.id: condition for condition in decision.conditions}
    assert by_id["low"].observed == pytest.approx(4)
    assert by_id["low"].outcome is not ConditionOutcome.PASS
    assert by_id["critical"].observed == 0
    assert by_id["critical"].outcome is ConditionOutcome.PASS
    assert by_id["findings"].outcome is ConditionOutcome.SKIPPED
    assert by_id["latency"].outcome is ConditionOutcome.PASS


def test_a_metric_without_a_direction_is_rejected_when_evaluated_directly(
    tmp_path: Path,
) -> None:
    store, baseline, candidate = _pair(tmp_path)
    gate = _gate(baseline=f"run:{baseline.run.id}")
    view = relative.prepare_baseline(
        store,
        gate,
        candidate,
        tuple(store.iter_trials(candidate.run.id)),
        baseline_ref=None,
        baseline_run_id=None,
        resamples=40,
        permutations=40,
    )
    with pytest.raises(GateCheckError, match="no declared direction"):
        relative.evaluate_relative(
            _condition("x-toxicity"), view, decision_mode="interval", resamples=40, permutations=40
        )


def test_a_regression_without_an_interval_and_a_labeled_diff_before_the_total(
    tmp_path: Path,
) -> None:
    store, baseline, candidate = _pair(tmp_path)
    gate = _gate(baseline=f"run:{baseline.run.id}")
    view = relative.prepare_baseline(
        store,
        gate,
        candidate,
        tuple(store.iter_trials(candidate.run.id)),
        baseline_ref=None,
        baseline_run_id=None,
        resamples=40,
        permutations=40,
    )
    total = next(
        diff
        for diff in view.experiment.comparisons[0].metrics
        if diff.metric == "task_success_rate"
    )
    bare = total.model_copy(update={"delta": 0.25, "ci_low": None, "ci_high": None})
    assert relative._regression(bare, "higher") == (-0.25, None, None)
    assert relative._regression(bare, "lower") == (0.25, None, None)
    labeled = total.model_copy(update={"labels": {"suite": "smoke"}})
    assert relative._lookup((labeled, total), "task_success_rate", None) is total
