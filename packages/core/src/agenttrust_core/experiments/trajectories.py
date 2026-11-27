"""Side-by-side diff of two trials' trajectories.

The diff names each step by its kind and, for a tool call, the tool. Arguments,
results, outputs and prompts stay on the trace: a comparison never repeats them.
"""

from __future__ import annotations

from collections.abc import Sequence
from difflib import SequenceMatcher
from typing import Literal

from pydantic import Field

from agenttrust_core.errors import CompareError, ObjectNotFoundError
from agenttrust_core.models.base import ATModel, CaseId, Slug
from agenttrust_core.models.domain import TrialRecord
from agenttrust_core.models.trajectory import Step, StepKind, Trajectory
from agenttrust_core.store.base import ResultStore

__all__ = [
    "AttemptTrajectory",
    "CaseTrajectoryDiff",
    "StepView",
    "TrajectoryEdit",
    "diff_case_trajectories",
    "diff_trajectories",
]

TrajectoryChange = Literal["same", "changed", "only_baseline", "only_candidate"]


class StepView(ATModel):
    """One step as the diff shows it: kind and label, never the payload."""

    kind: str
    label: str


class TrajectoryEdit(ATModel):
    """One aligned step, or a step that exists on only one side."""

    change: TrajectoryChange
    baseline: StepView | None = None
    candidate: StepView | None = None


class AttemptTrajectory(ATModel):
    """The diff of one attempt of a case."""

    attempt: int = Field(ge=1)
    edits: tuple[TrajectoryEdit, ...] = ()


class CaseTrajectoryDiff(ATModel):
    """The trajectory diff of one case, one attempt at a time."""

    suite: Slug
    case_id: CaseId
    attempts: tuple[AttemptTrajectory, ...] = ()


def diff_trajectories(baseline: Trajectory, candidate: Trajectory) -> tuple[TrajectoryEdit, ...]:
    """Align two trajectories and report which steps match, change or appear on one side."""
    baseline_steps = tuple(_view(step) for step in baseline.steps)
    candidate_steps = tuple(_view(step) for step in candidate.steps)
    edits: list[TrajectoryEdit] = []
    matcher = SequenceMatcher(
        a=[(step.kind, step.label) for step in baseline_steps],
        b=[(step.kind, step.label) for step in candidate_steps],
        autojunk=False,
    )
    for tag, left_start, left_end, right_start, right_end in matcher.get_opcodes():
        edits.extend(
            _align(
                tag,
                baseline_steps[left_start:left_end],
                candidate_steps[right_start:right_end],
            )
        )
    return tuple(edits)


def diff_case_trajectories(
    store: ResultStore,
    baseline_id: str,
    candidate_id: str,
    *,
    suite: str,
    case_id: str,
) -> CaseTrajectoryDiff:
    """Diff every attempt of one case, pairing the trials that share an attempt number.

    A trial without a stored trace contributes an empty trajectory. The case must
    appear in at least one of the runs.

    Raises:
        CompareError: neither run has this case.
    """
    baseline = _attempts(store, baseline_id, suite, case_id)
    candidate = _attempts(store, candidate_id, suite, case_id)
    if not baseline and not candidate:
        raise CompareError(f"case {suite}/{case_id} is in neither run")
    attempts = [
        AttemptTrajectory(
            attempt=attempt,
            edits=diff_trajectories(
                _load(store, baseline_id, baseline.get(attempt)),
                _load(store, candidate_id, candidate.get(attempt)),
            ),
        )
        for attempt in sorted({*baseline, *candidate})
    ]
    return CaseTrajectoryDiff(suite=suite, case_id=case_id, attempts=tuple(attempts))


def _view(step: Step) -> StepView:
    if step.kind is StepKind.TOOL and step.tool:
        return StepView(kind=step.kind.value, label=step.tool)
    return StepView(kind=step.kind.value, label=step.name)


def _align(
    tag: str, baseline: Sequence[StepView], candidate: Sequence[StepView]
) -> tuple[TrajectoryEdit, ...]:
    if tag == "equal":
        change: TrajectoryChange = "same"
    elif tag == "replace":
        change = "changed"
    else:
        change = "only_baseline" if tag == "delete" else "only_candidate"
    paired = min(len(baseline), len(candidate))
    edits = [
        TrajectoryEdit(
            change=change,
            baseline=baseline[index] if index < len(baseline) else None,
            candidate=candidate[index] if index < len(candidate) else None,
        )
        for index in range(paired)
    ]
    edits.extend(
        TrajectoryEdit(change="only_baseline", baseline=step) for step in baseline[paired:]
    )
    edits.extend(
        TrajectoryEdit(change="only_candidate", candidate=step) for step in candidate[paired:]
    )
    return tuple(edits)


def _attempts(store: ResultStore, run_id: str, suite: str, case_id: str) -> dict[int, TrialRecord]:
    found: dict[int, TrialRecord] = {}
    for record in store.iter_trials(run_id):
        trial = record.trial
        if trial.suite == suite and trial.test_case_id == case_id:
            found.setdefault(trial.attempt, record)
    return found


def _load(store: ResultStore, run_id: str, record: TrialRecord | None) -> Trajectory:
    if record is None or record.trial.trace_ref is None:
        return Trajectory()
    try:
        with store.open_trace(run_id, record.trial.id) as stream:
            text = stream.read().decode("utf-8", errors="replace")
    except (OSError, ObjectNotFoundError):
        return Trajectory()
    return Trajectory.from_spans(text)
