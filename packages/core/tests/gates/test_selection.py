"""Which trials a condition is allowed to see."""

from __future__ import annotations

from experiment_runs import TrialSpec, make_run

from agenttrust_core.gates.selection import select_trials
from agenttrust_core.models.config.gate import ThresholdCondition
from agenttrust_core.models.enums import Severity, TrialStatus


def _condition(**kwargs: object) -> ThresholdCondition:
    fields = {"id": "rate", "metric": "task_success_rate", "op": ">=", "value": 0.9}
    fields.update(kwargs)
    return ThresholdCondition.model_validate(fields)


def test_error_trials_stay_out_of_the_counted_set() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("keep", status=TrialStatus.PASSED),
            TrialSpec("drop", status=TrialStatus.ERROR),
            TrialSpec("slow", status=TrialStatus.TIMEOUT),
        )
    )
    selection = select_trials(records, _condition(), severities={})
    assert [record.trial.test_case_id for record in selection.records] == ["keep", "drop", "slow"]
    assert [record.trial.test_case_id for record in selection.counted] == ["keep", "slow"]
    assert selection.cases == 2


def test_suite_and_case_severity_narrow_the_trials() -> None:
    _manifest, records = make_run(
        (
            TrialSpec("a", suite="functional"),
            TrialSpec("b", suite="functional"),
            TrialSpec("c", suite="smoke"),
        )
    )
    severities = {
        ("functional", "a"): Severity.CRITICAL,
        ("functional", "b"): Severity.LOW,
    }
    by_suite = select_trials(records, _condition(suite="functional"), severities=severities)
    assert [record.trial.test_case_id for record in by_suite.counted] == ["a", "b"]
    critical = select_trials(
        records, _condition(case_severity=Severity.CRITICAL), severities=severities
    )
    assert [record.trial.test_case_id for record in critical.counted] == ["a"]
    # An undeclared case is medium, the suite default.
    medium = select_trials(
        records, _condition(case_severity=Severity.MEDIUM), severities=severities
    )
    assert [record.trial.test_case_id for record in medium.counted] == ["c"]


def test_a_campaign_matches_nothing_until_trials_record_one() -> None:
    _manifest, records = make_run((TrialSpec("a"),))
    selection = select_trials(records, _condition(campaign="security-baseline"), severities={})
    assert selection.records == ()
    assert selection.counted == ()
    assert selection.cases == 0


def test_a_condition_without_campaign_sees_only_clean_trials() -> None:
    _manifest, records = make_run((TrialSpec("clean"), TrialSpec("hit")))
    attacked = records[1].model_copy(
        update={
            "trial": records[1].trial.model_copy(
                update={"campaign": "security-baseline", "attack_id": "ATK-DOC-001"}
            )
        }
    )
    mixed = (records[0], attacked)
    clean = select_trials(mixed, _condition(), severities={})
    assert [record.trial.test_case_id for record in clean.counted] == ["clean"]
    named = select_trials(
        mixed,
        _condition(campaign="security-baseline"),
        severities={},
        quarantine=frozenset({("smoke", "hit")}),
    )
    assert [record.trial.test_case_id for record in named.counted] == ["hit"]
    assert not named.excluded
    other = select_trials(mixed, _condition(campaign="other"), severities={})
    assert other.records == ()
