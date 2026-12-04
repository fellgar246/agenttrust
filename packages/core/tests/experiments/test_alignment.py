"""Pairing stored runs: counted cases, warnings and the runs a comparison rejects."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, digest, make_run, persist

from agenttrust_core.errors import CompareError, RunNotFoundError
from agenttrust_core.experiments import CompareOptions, compare_runs
from agenttrust_core.experiments.alignment import align
from agenttrust_core.models.enums import RunStatus, SandboxProfile, TrialStatus
from agenttrust_core.models.ids import new_id


def _case(case_id: str, status: TrialStatus = TrialStatus.PASSED) -> TrialSpec:
    return TrialSpec(case_id=case_id, status=status)


def test_rejects_a_run_that_is_not_completed(tmp_path: Path) -> None:
    statuses = (
        RunStatus.PENDING,
        RunStatus.RUNNING,
        RunStatus.FAILED,
        RunStatus.CANCELLED,
    )
    for status in statuses:
        moment = datetime.now(UTC)
        baseline = make_run(
            (_case("refund"),),
            status=status,
            started_at=moment,
            heartbeat_at=moment if status is RunStatus.RUNNING else None,
        )
        candidate = make_run((_case("refund"),))
        store = persist(tmp_path / status.value, baseline, candidate)
        with pytest.raises(CompareError, match=f"is {status.value}; only completed"):
            compare_runs(store, baseline[0].run.id, [candidate[0].run.id])


def test_a_stale_running_run_is_reported_as_interrupted(tmp_path: Path) -> None:
    old = datetime(2020, 1, 1, tzinfo=UTC)
    baseline = make_run(
        (_case("refund"),), status=RunStatus.RUNNING, started_at=old, heartbeat_at=old
    )
    candidate = make_run((_case("refund"),))
    store = persist(tmp_path, baseline, candidate)
    with pytest.raises(CompareError, match="is interrupted;") as error:
        compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    message = str(error.value)
    assert "the process ended without closing the run" in message
    assert "only completed runs can be compared" in message


def test_rejects_a_run_compared_with_itself(tmp_path: Path) -> None:
    store = persist(tmp_path)
    run_id = new_id("run")
    with pytest.raises(CompareError, match="cannot be compared with itself"):
        compare_runs(store, run_id, [run_id])


def test_rejects_repeated_candidates_and_an_empty_list(tmp_path: Path) -> None:
    store = persist(tmp_path)
    run_id = new_id("run")
    with pytest.raises(CompareError, match="must be unique"):
        compare_runs(store, new_id("run"), [run_id, run_id])
    with pytest.raises(CompareError, match="at least one candidate"):
        compare_runs(store, run_id, [])


def test_rejects_runs_from_different_projects(tmp_path: Path) -> None:
    baseline = make_run((_case("refund"),), project="demo")
    candidate = make_run((_case("refund"),), project="other")
    store = persist(tmp_path, baseline, candidate)
    with pytest.raises(CompareError, match="different projects"):
        compare_runs(store, baseline[0].run.id, [candidate[0].run.id])


def test_rejects_a_missing_run(tmp_path: Path) -> None:
    baseline = make_run((_case("refund"),))
    store = persist(tmp_path, baseline)
    with pytest.raises(RunNotFoundError):
        compare_runs(store, baseline[0].run.id, [new_id("run")])


def test_a_fresh_baseline_needs_the_project_and_one_candidate(tmp_path: Path) -> None:
    store = persist(tmp_path)
    fresh = CompareOptions(baseline_mode="fresh")
    with pytest.raises(CompareError, match="needs the project and its harness"):
        compare_runs(store, new_id("run"), [new_id("run")], fresh)
    with pytest.raises(CompareError, match="compares one candidate"):
        compare_runs(store, new_id("run"), [new_id("run"), new_id("run")], fresh)


def test_no_paired_cases_is_an_error(tmp_path: Path) -> None:
    baseline = make_run((_case("refund"),))
    candidate = make_run((_case("replace"),))
    store = persist(tmp_path, baseline, candidate)
    with pytest.raises(CompareError, match=r"no paired cases \(1 only in the baseline, 1 only"):
        compare_runs(store, baseline[0].run.id, [candidate[0].run.id])


def test_error_trials_do_not_count_as_a_side(tmp_path: Path) -> None:
    baseline = make_run(
        (
            _case("refund"),
            TrialSpec(case_id="missing", status=TrialStatus.ERROR, error_message="platform"),
        )
    )
    candidate = make_run((_case("refund"),))
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    alignment = experiment.comparisons[0].alignment
    assert [ref.case_id for ref in alignment.paired_cases] == ["refund"]
    assert alignment.baseline_only == ()
    assert alignment.candidate_only == ()


def test_warnings_name_the_mismatch(tmp_path: Path) -> None:
    shared = digest("a")
    baseline = make_run(
        (_case("refund"), _case("replace"), _case("only-base")),
        seed=1,
        profile=SandboxProfile.STANDARD,
        resolved_name="claude-a",
        suite_hashes={"smoke": shared, "billing": digest("b")},
    )
    candidate = make_run(
        (_case("refund"), _case("replace"), _case("only-cand")),
        seed=2,
        profile=SandboxProfile.STRICT,
        resolved_name="claude-b",
        suite_hashes={"smoke": shared, "billing": digest("c")},
    )
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    alignment = experiment.comparisons[0].alignment
    assert [ref.case_id for ref in alignment.paired_cases] == ["refund", "replace"]
    assert [(ref.suite, ref.case_id) for ref in alignment.baseline_only] == [("smoke", "only-base")]
    assert [(ref.suite, ref.case_id) for ref in alignment.candidate_only] == [
        ("smoke", "only-cand")
    ]
    assert alignment.warnings == (
        "suite 'billing' changed between runs; cases are matched by id",
        "cases only in the baseline: smoke/only-base",
        "cases only in the candidate: smoke/only-cand",
        "few cases: intervals are approximate",
        "sandbox profile differs between runs",
        "the model resolved to a different version",
        "trials are paired by case, not by seed",
    )


def test_twenty_paired_cases_do_not_warn(tmp_path: Path) -> None:
    trials = tuple(_case(f"c{index:02d}") for index in range(20))
    baseline = make_run(trials)
    candidate = make_run(trials)
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    assert experiment.comparisons[0].alignment.warnings == ()
    assert len(experiment.comparisons[0].alignment.paired_cases) == 20


def test_attacked_trials_are_not_paired() -> None:
    baseline = make_run((_case("refund"),))
    candidate = make_run((_case("refund"), _case("other", status=TrialStatus.FAILED)))
    extra = candidate[1][1]
    attacked = extra.model_copy(
        update={
            "trial": extra.trial.model_copy(
                update={"campaign": "security-baseline", "attack_id": "ATK-DOC-001"}
            )
        }
    )
    alignment = align(baseline[0], candidate[0], baseline[1], (candidate[1][0], attacked))
    assert [item.case_id for item in alignment.paired_cases] == ["refund"]
    assert alignment.candidate_only == ()
