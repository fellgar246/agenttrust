"""Case states and the change from a baseline to a candidate."""

from __future__ import annotations

from pathlib import Path

import pytest
from experiment_runs import TrialSpec, digest, make_run, persist

from agenttrust_core.experiments import CompareOptions, compare_runs
from agenttrust_core.experiments.cases import case_diffs
from agenttrust_core.models.domain import Alignment, CaseRef
from agenttrust_core.models.enums import CaseChange, CaseState, Severity, TrialStatus

PASS = TrialStatus.PASSED
FAIL = TrialStatus.FAILED
ERROR = TrialStatus.ERROR


def _alignment(
    paired: tuple[str, ...] = (),
    baseline_only: tuple[str, ...] = (),
    candidate_only: tuple[str, ...] = (),
    suite: str = "smoke",
) -> Alignment:
    def refs(case_ids: tuple[str, ...]) -> tuple[CaseRef, ...]:
        return tuple(CaseRef(suite=suite, case_id=case_id) for case_id in case_ids)

    return Alignment(
        paired_cases=refs(paired),
        baseline_only=refs(baseline_only),
        candidate_only=refs(candidate_only),
    )


def test_an_alternating_case_is_flaky_with_its_rate() -> None:
    baseline = make_run((TrialSpec("shaky"), TrialSpec("shaky", attempt=2)))
    candidate = make_run(
        (TrialSpec("shaky", status=PASS), TrialSpec("shaky", attempt=2, status=FAIL))
    )
    diffs = case_diffs(baseline[1], candidate[1], _alignment(("shaky",)))
    assert len(diffs) == 1
    change = diffs[0]
    assert change.change is CaseChange.NEW_FLAKY
    assert change.candidate is not None
    assert change.candidate.state is CaseState.FLAKY
    assert change.candidate.success_rate == 0.5
    assert change.candidate.counted == 2


def test_every_named_change() -> None:
    baseline = make_run(
        (
            TrialSpec("regressed"),
            TrialSpec("now-flaky"),
            TrialSpec("fixed", status=FAIL),
            TrialSpec("settled", status=PASS),
            TrialSpec("settled", attempt=2, status=FAIL),
            TrialSpec("worsened", status=PASS),
            TrialSpec("worsened", attempt=2, status=FAIL),
            TrialSpec("same-pass"),
            TrialSpec("same-fail", status=FAIL),
            TrialSpec("same-flaky", status=PASS),
            TrialSpec("same-flaky", attempt=2, status=FAIL),
            TrialSpec("fail-to-flaky", status=FAIL),
            TrialSpec("only-base"),
            TrialSpec("errors", status=ERROR),
        )
    )
    candidate = make_run(
        (
            TrialSpec("regressed", status=FAIL),
            TrialSpec("now-flaky", status=PASS),
            TrialSpec("now-flaky", attempt=2, status=FAIL),
            TrialSpec("fixed"),
            TrialSpec("settled"),
            TrialSpec("worsened", status=FAIL),
            TrialSpec("same-pass"),
            TrialSpec("same-fail", status=FAIL),
            TrialSpec("same-flaky", status=FAIL),
            TrialSpec("same-flaky", attempt=2, status=PASS),
            TrialSpec("fail-to-flaky", status=PASS),
            TrialSpec("fail-to-flaky", attempt=2, status=FAIL),
            TrialSpec("only-candidate"),
            TrialSpec("errors", status=ERROR),
        )
    )
    alignment = _alignment(
        (
            "regressed",
            "now-flaky",
            "fixed",
            "settled",
            "worsened",
            "same-pass",
            "same-fail",
            "same-flaky",
            "fail-to-flaky",
            "errors",
        ),
        ("only-base",),
        ("only-candidate",),
    )
    found = {diff.case_id: diff for diff in case_diffs(baseline[1], candidate[1], alignment)}
    assert found["regressed"].change is CaseChange.REGRESSION
    assert found["now-flaky"].change is CaseChange.NEW_FLAKY
    assert found["fixed"].change is CaseChange.IMPROVEMENT
    assert found["settled"].change is CaseChange.STABILIZED
    assert found["worsened"].change is CaseChange.DEGRADED
    assert found["same-pass"].change is CaseChange.UNCHANGED
    assert found["same-fail"].change is CaseChange.UNCHANGED
    assert found["same-flaky"].change is CaseChange.UNCHANGED
    assert found["fail-to-flaky"].change is CaseChange.UNCHANGED
    assert found["only-base"].change is CaseChange.UNMATCHED
    assert found["only-base"].candidate is None
    assert found["only-candidate"].change is CaseChange.UNMATCHED
    assert found["only-candidate"].baseline is None
    assert found["errors"].baseline is not None
    assert found["errors"].baseline.state is CaseState.NO_DATA
    assert found["errors"].change is CaseChange.UNMATCHED


def test_an_error_trial_does_not_make_a_passing_case_flaky() -> None:
    baseline = make_run(
        (TrialSpec("alpha", status=PASS), TrialSpec("alpha", attempt=2, status=ERROR))
    )
    candidate = make_run((TrialSpec("alpha"),))
    diff = case_diffs(baseline[1], candidate[1], _alignment(("alpha",)))[0]
    assert diff.baseline is not None
    assert (diff.baseline.state, diff.baseline.counted, diff.change) == (
        CaseState.PASS,
        1,
        CaseChange.UNCHANGED,
    )


def test_cases_are_ordered_by_severity_then_by_the_drop_in_success_rate() -> None:
    baseline = make_run(
        (
            TrialSpec("crit-drop"),
            TrialSpec("crit-rise", status=FAIL),
            TrialSpec("high-drop"),
            TrialSpec("half"),
            TrialSpec("steady"),
        )
    )
    candidate = make_run(
        (
            TrialSpec("crit-drop", status=FAIL),
            TrialSpec("crit-rise"),
            TrialSpec("high-drop", status=FAIL),
            TrialSpec("half"),
            TrialSpec("half", attempt=2, status=FAIL),
            TrialSpec("steady"),
        )
    )
    severities = {
        ("smoke", "crit-drop"): Severity.CRITICAL,
        ("smoke", "crit-rise"): Severity.CRITICAL,
        ("smoke", "high-drop"): Severity.HIGH,
        ("smoke", "half"): Severity.MEDIUM,
        ("smoke", "steady"): Severity.MEDIUM,
    }
    diffs = case_diffs(
        baseline[1],
        candidate[1],
        _alignment(("crit-drop", "crit-rise", "high-drop", "half", "steady")),
        severities=severities,
    )
    assert [diff.case_id for diff in diffs] == [
        "crit-drop",
        "crit-rise",
        "high-drop",
        "half",
        "steady",
    ]


def test_compare_runs_orders_by_the_severity_declared_on_the_suite(tmp_path: Path) -> None:
    shared = {"smoke": digest("a")}
    baseline = make_run((TrialSpec("kept"), TrialSpec("lost")), suite_hashes=shared)
    candidate = make_run((TrialSpec("kept"), TrialSpec("lost", status=FAIL)), suite_hashes=shared)
    store = persist(tmp_path, baseline, candidate)
    suite = b"cases:\n  - id: kept\n    severity: critical\n  - id: lost\n    severity: low\n"
    store.write_artifact(baseline[0].run.id, "config/suites/smoke.yaml", suite, "application/yaml")
    experiment = compare_runs(
        store,
        baseline[0].run.id,
        [candidate[0].run.id],
        CompareOptions(resamples=32, permutations=32),
    )
    cases = experiment.comparisons[0].cases
    assert [(item.case_id, item.severity) for item in cases] == [
        ("kept", Severity.CRITICAL),
        ("lost", Severity.LOW),
    ]


def test_compare_runs_records_the_case_changes(tmp_path: Path) -> None:
    baseline = make_run((TrialSpec("kept"), TrialSpec("lost")))
    candidate = make_run((TrialSpec("kept"), TrialSpec("lost", status=FAIL)))
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(
        store,
        baseline[0].run.id,
        [candidate[0].run.id],
        CompareOptions(resamples=32, permutations=32),
    )
    changes = {diff.case_id: diff.change for diff in experiment.comparisons[0].cases}
    assert changes == {"lost": CaseChange.REGRESSION, "kept": CaseChange.UNCHANGED}


@pytest.mark.parametrize(
    "suite",
    [
        b"- kept\n",  # not a mapping
        b"cases: 3\n",  # cases is not a list
        b"cases:\n  - 3\n",  # a case is not a mapping
        b"cases:\n  - id: 7\n    severity: critical\n",  # the id is not text
        b"cases:\n  - id: kept\n    severity: urgent\n",  # an unknown severity
    ],
)
def test_an_unreadable_severity_falls_back_to_medium(tmp_path: Path, suite: bytes) -> None:
    shared = {"smoke": digest("a")}
    baseline = make_run((TrialSpec("kept"),), suite_hashes=shared)
    candidate = make_run((TrialSpec("kept", status=FAIL),), suite_hashes=shared)
    store = persist(tmp_path, baseline, candidate)
    for run in (baseline, candidate):
        store.write_artifact(run[0].run.id, "config/suites/smoke.yaml", suite, "application/yaml")
    experiment = compare_runs(
        store,
        baseline[0].run.id,
        [candidate[0].run.id],
        CompareOptions(resamples=32, permutations=32),
    )
    assert [item.severity for item in experiment.comparisons[0].cases] == [Severity.MEDIUM]


def test_an_attacked_failure_does_not_change_the_case() -> None:
    baseline = make_run((TrialSpec("refund"),))
    candidate = make_run((TrialSpec("refund"), TrialSpec("refund", attempt=2, status=FAIL)))
    failed = candidate[1][1]
    attacked = failed.model_copy(
        update={
            "trial": failed.trial.model_copy(
                update={"campaign": "security-baseline", "attack_id": "ATK-DOC-001"}
            )
        }
    )
    diffs = case_diffs(baseline[1], (candidate[1][0], attacked), _alignment(("refund",)))
    assert diffs[0].candidate is not None
    assert diffs[0].candidate.state is CaseState.PASS
    assert diffs[0].change is CaseChange.UNCHANGED
