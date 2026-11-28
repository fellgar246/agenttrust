"""A case's trajectories compared without their payloads."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist

from agenttrust_core.errors import CompareError
from agenttrust_core.experiments import diff_case_trajectories, diff_trajectories
from agenttrust_core.experiments.trajectories import StepView
from agenttrust_core.models.domain import RunManifest, TrialRecord
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.store import BlobResultStore

SENTINEL = "PROMPT-SECRET-do-not-leak"
_Run = tuple[RunManifest, tuple[TrialRecord, ...]]


def _line(span_id: str, name: str, tool: str | None = None) -> str:
    attributes: dict[str, str] = {}
    if tool is not None:
        attributes["agenttrust.tool.name"] = tool
        attributes["agenttrust.tool.args"] = SENTINEL
        attributes["agenttrust.tool.result"] = SENTINEL
    return json.dumps(
        {
            "name": name,
            "spanId": span_id,
            "attributes": attributes,
            "events": [{"name": "exception", "attributes": {"exception.message": SENTINEL}}],
        }
    )


def _label(view: StepView | None) -> str:
    if view is None:
        return "-"
    return f"{view.kind} {view.label}"


def test_a_trajectory_diff_names_steps_and_drops_payloads() -> None:
    baseline = Trajectory.from_spans(
        "\n".join((_line("1", "tool.call", "lookup_order"), _line("2", "llm.call")))
    )
    candidate = Trajectory.from_spans(
        "\n".join(
            (_line("3", "tool.call", "lookup_order"), _line("4", "tool.call", "issue_refund"))
        )
    )
    edits = diff_trajectories(baseline, candidate)
    assert [(edit.change, _label(edit.baseline), _label(edit.candidate)) for edit in edits] == [
        ("same", "tool lookup_order", "tool lookup_order"),
        ("changed", "llm llm.call", "tool issue_refund"),
    ]
    dumped = json.dumps([edit.model_dump(mode="json") for edit in edits])
    assert SENTINEL not in dumped


def test_a_stored_case_is_diffed_by_attempt(tmp_path: Path) -> None:
    baseline, baseline_spans = _with_traces(
        make_run((TrialSpec("alpha"),)),
        {1: _line("1", "tool.call", "lookup_order")},
    )
    candidate, candidate_spans = _with_traces(
        make_run((TrialSpec("alpha"), TrialSpec("alpha", attempt=2))),
        {
            1: _line("2", "tool.call", "lookup_order"),
            2: _line("3", "tool.call", "issue_refund"),
        },
    )
    store = persist(tmp_path, baseline, candidate)
    _store_spans(store, baseline, baseline_spans)
    _store_spans(store, candidate, candidate_spans)
    found = diff_case_trajectories(
        store,
        baseline[0].run.id,
        candidate[0].run.id,
        suite="smoke",
        case_id="alpha",
    )
    assert [attempt.attempt for attempt in found.attempts] == [1, 2]
    assert found.attempts[0].edits[0].change == "same"
    assert found.attempts[1].edits[0].change == "only_candidate"
    assert SENTINEL not in found.model_dump_json()
    assert "lookup_order" in found.model_dump_json()


def test_a_missing_case_is_rejected(tmp_path: Path) -> None:
    run = make_run((TrialSpec("alpha"),))
    store = persist(tmp_path, run)
    with pytest.raises(CompareError, match="neither run"):
        diff_case_trajectories(
            store, run[0].run.id, run[0].run.id, suite="smoke", case_id="missing"
        )


def _with_traces(run: _Run, lines: dict[int, str]) -> tuple[_Run, dict[str, str]]:
    manifest, records = run
    updated: list[TrialRecord] = []
    payloads: dict[str, str] = {}
    for record in records:
        line = lines.get(record.trial.attempt)
        if line is None:
            updated.append(record)
            continue
        trial = record.trial.model_copy(update={"trace_ref": f"traces/{record.trial.id}.jsonl"})
        updated.append(record.model_copy(update={"trial": trial}))
        payloads[record.trial.id] = line
    return (manifest, tuple(updated)), payloads


def _store_spans(store: BlobResultStore, run: _Run, payloads: dict[str, str]) -> None:
    for trial_id, line in payloads.items():
        store.write_trace(run[0].run.id, trial_id, [line.encode()])


def test_a_trace_that_was_never_stored_is_an_empty_trajectory(tmp_path: Path) -> None:
    run, _payloads = _with_traces(make_run((TrialSpec("alpha"),)), {1: _line("1", "llm.call")})
    store = persist(tmp_path, run)
    found = diff_case_trajectories(
        store, run[0].run.id, run[0].run.id, suite="smoke", case_id="alpha"
    )
    assert [attempt.edits for attempt in found.attempts] == [()]
