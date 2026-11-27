"""Conditions that compare a run with its baseline."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from builders import project_for
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.errors import GateCheckError
from agenttrust_core.gates import GateOptions, check_gate
from agenttrust_core.models.config.gate import BaselineCondition, GateFile
from agenttrust_core.models.enums import ConditionOutcome, GateResult, TrialStatus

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
