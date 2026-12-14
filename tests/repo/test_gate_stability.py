"""Test the exact comparison and its sanitized diagnostics."""

from __future__ import annotations

import runpy
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import gate_stability
import pytest
from gate_stability import Sample, StabilityError, compare
from store_records import make_trial

from agenttrust_core.models.domain import ConditionResult, GateDecision
from agenttrust_core.models.enums import (
    ConditionOutcome,
    GateResult,
    RunStatus,
    RunTrigger,
    TrialStatus,
)
from agenttrust_core.models.ids import new_id


def _sample() -> Sample:
    case = ("functional", "order-status", 4)
    extension = new_id("run")
    trial_id = new_id("trl")
    decision = GateDecision(
        id=new_id("gdc"),
        gate_id="stability",
        gate_version="sha256:" + "a" * 64,
        run_id="run_00000000000000000000000000",
        result=GateResult.INCONCLUSIVE,
        blocked=True,
        decision_mode="interval",
        confidence=0.95,
        conditions=(
            ConditionResult(
                id="functional-success",
                expected=">= 0.9",
                outcome=ConditionOutcome.INCONCLUSIVE,
                observed=1.0,
                ci_low=0.82,
                ci_high=1.0,
                n=12,
                reason="same result",
                extra_trials=3,
                extra_rounds=1,
                rerun_stop="max_extra_trials",
                evidence_refs=(
                    "run:run_00000000000000000000000000",
                    f"run:{extension}",
                    f"trial:{trial_id}",
                    f"span:{trial_id}/{new_id('trl')}",
                    "trial:trl_00000000000000000000000000",
                ),
            ),
        ),
        extension_run_id=extension,
        extra_trials=3,
        created_at=datetime.now(UTC),
        inputs_digest="sha256:" + "b" * 64,
        signature=f"synthetic-{extension}",
    )
    return Sample(decision, {trial_id: case})


def _change(sample: Sample, field: str, value: object) -> Sample:
    condition = sample.decision.conditions[0].model_copy(update={field: value})
    decision = sample.decision.model_copy(update={"conditions": (condition,)})
    return Sample(decision, sample.extension_trials)


def test_independent_extensions_are_identical_after_normalization() -> None:
    first, second = _sample(), _sample()
    second = Sample(
        second.decision.model_copy(update={"inputs_digest": "sha256:" + "c" * 64}),
        second.extension_trials,
    )
    assert first.decision != second.decision
    assert first.extension_trials != second.extension_trials
    stable, report = compare([first, second])
    assert stable
    assert "2/2 identical (100.0%)" in report
    assert "Extra trials per check: 3, 3" in report


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("outcome", ConditionOutcome.FAIL),
        ("observed", 0.99999999999999),
        ("extra_trials", 6),
        ("reason", "PAYLOAD-SENTINEL"),
        ("evidence_refs", ("trial:trl_00000000000000000000000001",)),
    ],
)
def test_exact_changes_name_the_field_without_values(field: str, value: object) -> None:
    first = _sample()
    stable, report = compare([first] * 9 + [_change(first, field, value)])
    assert not stable
    assert "9/10 identical (90.0%)" in report
    assert f"Check 10 differs from check 1 in conditions[functional-success].{field}" in report
    assert "PAYLOAD-SENTINEL" not in report


def test_threshold_is_inclusive() -> None:
    first = _sample()
    changed = _change(first, "n", 13)
    stable, report = compare([first] * 49 + [changed])
    assert stable
    assert "49/50 identical (98.0%)" in report
    stable, report = compare([first] * 48 + [changed, changed])
    assert not stable
    assert "48/50 identical (96.0%)" in report


def test_base_id_and_extension_presence_are_compared() -> None:
    first, second = _sample(), _sample()
    changed = second.decision.model_copy(update={"run_id": new_id("run"), "extension_run_id": None})
    stable, report = compare([first, Sample(changed, second.extension_trials)])
    assert not stable
    assert "extension_run_id" in report
    assert "run_id" in report
    assert changed.run_id not in report


def test_main_writes_a_safe_report_for_an_infrastructure_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(_directory: Path) -> list[Sample]:
        raise StabilityError("Check 2 failed with CLI exit 2.")

    report = tmp_path / "stability.txt"
    monkeypatch.setattr("gate_stability.run_checks", fail)
    assert gate_stability.main(["--report", str(report)]) == 1
    text = report.read_text()
    assert "Check 2 failed with CLI exit 2." in text
    assert "Elapsed time:" in text


def test_cli_exit_two_fails_the_iteration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        gate_stability.subprocess,
        "run",
        lambda args, **kwargs: subprocess.CompletedProcess(
            args, 2, stdout=b"PAYLOAD-SENTINEL", stderr=b"PAYLOAD-SENTINEL"
        ),
    )
    with pytest.raises(StabilityError, match=r"Check 2 failed with CLI exit 2\.$"):
        gate_stability._cli(tmp_path, tmp_path, "Check 2", "gate", exits=(0, 1))


@pytest.mark.parametrize(
    ("invalid", "message"),
    [
        ("no_extension", "did not add adaptive trials"),
        ("failed_extension", "did not complete its adaptive extension cleanly"),
        ("bad_counts", "reported inconsistent adaptive trials"),
    ],
)
def test_rejects_invalid_extensions(
    invalid: str, message: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = _sample()
    decision = sample.decision
    if invalid == "no_extension":
        decision = decision.model_copy(update={"extension_run_id": None})
    monkeypatch.setattr(
        gate_stability, "_cli", lambda *_args, **_kwargs: decision.model_dump_json().encode()
    )
    run = SimpleNamespace(
        status=RunStatus.FAILED if invalid == "failed_extension" else RunStatus.COMPLETED,
        stop_reason=None,
        trigger=RunTrigger.RERUN,
        extends=decision.run_id,
        counts=SimpleNamespace(error=0, timeout=0),
    )

    def records(run_id: str):
        record = make_trial(run_id)
        error = record.trial.model_copy(update={"status": TrialStatus.ERROR})
        return iter((record, record.model_copy(update={"trial": error})))

    store = SimpleNamespace(
        get_run=lambda _: SimpleNamespace(run=run),
        iter_trials=records,
    )
    monkeypatch.setattr(gate_stability, "open_local_store", lambda *_args, **_kwargs: store)
    with pytest.raises(StabilityError, match=message):
        gate_stability._sample(tmp_path, tmp_path, decision.run_id, 1)


def test_unreadable_input_fails_without_exposing_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(_directory: Path) -> list[Sample]:
        raise OSError("PAYLOAD-SENTINEL")

    report = tmp_path / "stability.txt"
    monkeypatch.setattr(gate_stability, "run_checks", fail)
    assert gate_stability.main(["--report", str(report)]) == 1
    assert "Could not read" in report.read_text()
    assert "PAYLOAD-SENTINEL" not in report.read_text()


def test_command_line_entry_point(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["gate_stability.py", "--help"])
    with pytest.raises(SystemExit) as result:
        runpy.run_path(gate_stability.__file__, run_name="__main__")
    assert result.value.code == 0
