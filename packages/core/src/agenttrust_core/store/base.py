"""The result store interface and its query models."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import UTC, datetime
from typing import BinaryIO, Literal, Protocol, runtime_checkable

from agenttrust_core.models.base import ATModel, Sha256Digest, UtcDatetime
from agenttrust_core.models.domain import (
    BenchmarkResult,
    CachedJudgment,
    CostSummary,
    Experiment,
    GateDecision,
    GateOverride,
    JudgeCalibrationRecord,
    MetricValue,
    RunManifest,
    TrialCounts,
    TrialRecord,
)
from agenttrust_core.models.enums import RunStatus, RunStopReason, RunTrigger
from agenttrust_core.store.status import observed_status

__all__ = ["CORRUPT", "ResultStore", "RunFilter", "RunSummary", "RunUpdate"]

CORRUPT: Literal["corrupt"] = "corrupt"
"""``RunSummary.status`` of a run whose manifest cannot be read."""


class RunUpdate(ATModel):
    """Changes to a run; every field set here replaces the stored value."""

    status: RunStatus | None = None
    finished_at: UtcDatetime | None = None
    heartbeat_at: UtcDatetime | None = None
    metrics: Mapping[str, MetricValue] | None = None
    cost: CostSummary | None = None
    counts: TrialCounts | None = None
    stop_reason: RunStopReason | None = None
    model_resolved_name: str | None = None
    """Exact model version to store on ``agent_version.model``. The first one a trial reports."""
    cassettes_lock: Sha256Digest | None = None
    """Digest of the cassette lock this run recorded into."""
    resumptions: tuple[UtcDatetime, ...] | None = None
    """Replaces the stored list of resume times."""
    clear_stop_reason: bool = False
    """Drop ``stop_reason``. A stored null is otherwise left as it is."""
    clear_finished_at: bool = False
    """Drop ``finished_at`` while a resumed run is open again."""
    planned_trials: int | None = None
    """Replaces the stored planned count, so a later round is part of the same run."""


class RunFilter(ATModel):
    """Criteria for ``list_runs``; a run must match every criterion that is set."""

    status: frozenset[RunStatus] | None = None
    agent_config_hash: Sha256Digest | None = None
    since: UtcDatetime | None = None
    """Only runs started at or after this time."""
    trigger: frozenset[RunTrigger] | None = None

    @property
    def is_empty(self) -> bool:
        return all(value is None for value in self.model_dump().values())


class RunSummary(ATModel):
    """One row of ``list_runs``, read from the run manifest only.

    A run whose manifest is invalid is listed with ``status="corrupt"``, a ``problem``
    and no other details.
    """

    run_id: str
    status: RunStatus | Literal["corrupt"]
    problem: str | None = None
    project: str | None = None
    agent_id: str | None = None
    agent_version_id: str | None = None
    agent_config_hash: Sha256Digest | None = None
    trigger: RunTrigger | None = None
    started_at: UtcDatetime | None = None
    finished_at: UtcDatetime | None = None
    heartbeat_at: UtcDatetime | None = None
    """Last stored beat. ``None`` when the run never wrote one, or when it is corrupt."""
    planned_trials: int | None = None
    resumptions: int = 0
    """How many times the run was resumed. Zero when it never was."""
    counts: TrialCounts | None = None
    cost: CostSummary | None = None

    @classmethod
    def of(cls, manifest: RunManifest, now: datetime | None = None) -> RunSummary:
        """One row. ``status`` is the status observed at ``now`` (default: the current time)."""
        run = manifest.run
        moment = datetime.now(UTC) if now is None else now
        return cls(
            run_id=run.id,
            status=observed_status(run, moment),
            project=run.project,
            agent_id=manifest.agent_version.agent_id,
            agent_version_id=run.agent_version_id,
            agent_config_hash=manifest.agent_version.config_hash,
            trigger=run.trigger,
            started_at=run.started_at,
            finished_at=run.finished_at,
            heartbeat_at=run.heartbeat_at,
            planned_trials=run.planned_trials,
            resumptions=len(run.resumptions),
            counts=run.counts,
            cost=run.cost,
        )

    def matches(self, criteria: RunFilter | None) -> bool:
        """Whether the run passes ``criteria``; corrupt runs pass only an empty filter."""
        if criteria is None or criteria.is_empty:
            return True
        if self.status == CORRUPT:
            return False
        return (
            (criteria.status is None or self.status in criteria.status)
            and (
                criteria.agent_config_hash is None
                or self.agent_config_hash == criteria.agent_config_hash
            )
            and (
                criteria.since is None
                or (self.started_at is not None and self.started_at >= criteria.since)
            )
            and (criteria.trigger is None or self.trigger in criteria.trigger)
        )


@runtime_checkable
class ResultStore(Protocol):
    """Persistent record of runs, trials, traces, artifacts, experiments and gate decisions.

    Each run has a single writer (the process that executes it). Records are
    immutable except the run manifest, which ``update_run`` rewrites atomically.
    A crash-tolerant writer stores a trial's trace, then its record, then updates the
    run counts; readers tolerate trials not yet reflected in the counts.
    """

    # ------------------------------------------------------------------ writing

    def create_run(self, manifest: RunManifest) -> None:
        """Store a new run; ``RunAlreadyExistsError`` if the id is taken."""
        ...

    def update_run(
        self, run_id: str, update: RunUpdate | Callable[[RunManifest], RunUpdate]
    ) -> RunManifest:
        """Apply ``update`` to the stored manifest and return the new manifest.

        ``update`` may be a function of the current manifest (for example to increment
        ``counts``); it runs under the run's lock, so concurrent updates are not lost.
        """
        ...

    def write_trial(self, run_id: str, record: TrialRecord) -> None:
        """Store a trial record once; ``TrialAlreadyExistsError`` on a second write."""
        ...

    def write_trace(self, run_id: str, trial_id: str, chunks: Iterable[bytes]) -> str:
        """Store a trial's trace (JSON lines) once and return its ``trace_ref``."""
        ...

    def write_artifact(
        self, run_id: str, name: str, data: bytes | BinaryIO, media_type: str
    ) -> str:
        """Store a file of the run and return its name, relative to the run.

        ``name`` starts with ``config/``, ``artifacts/``, ``reports/`` or ``logs/``.
        """
        ...

    # ------------------------------------------------------------------ reading

    def get_run(self, run_id: str) -> RunManifest:
        """``RunNotFoundError`` if missing, ``CorruptRecordError`` if unreadable."""
        ...

    def list_runs(
        self, filter: RunFilter | None = None, limit: int | None = 50
    ) -> list[RunSummary]:
        """Runs matching ``filter``, newest first, at most ``limit`` of them.

        ``limit`` of ``None`` lists every match. Never raises for a corrupt manifest:
        that run is listed as ``corrupt``.
        """
        ...

    def iter_trials(self, run_id: str) -> Iterator[TrialRecord]:
        """The run's trial records, in creation order."""
        ...

    def open_trace(self, run_id: str, trial_id: str) -> BinaryIO: ...

    def open_artifact(self, run_id: str, name: str) -> BinaryIO: ...

    # ------------------------------------------------------------------ maintenance

    def delete_run(self, run_id: str) -> None:
        """Remove the run and everything under it; deleting a missing run is a no-op."""
        ...

    # ------------------------------------------------------------------ tags

    def set_tag(self, tag: str, run_id: str) -> None:
        """Point ``tag`` (for example ``prod-current``) at a run."""
        ...

    def resolve_tag(self, tag: str) -> str:
        """The run id a tag points at; ``TagNotFoundError`` if it is not set."""
        ...

    def list_tags(self) -> list[tuple[str, str]]:
        """``(name, run id)`` for every tag, by name. A corrupt tag is skipped."""
        ...

    # ------------------------------------------------------------------ experiments

    def write_experiment(self, experiment: Experiment) -> None:
        """Store an experiment once; ``ExperimentAlreadyExistsError`` if the id is taken."""
        ...

    def get_experiment(self, experiment_id: str) -> Experiment:
        """``ExperimentNotFoundError`` if missing, ``CorruptRecordError`` if unreadable."""
        ...

    def list_experiments(self, limit: int = 50) -> list[Experiment]:
        """Stored experiments, newest first, at most ``limit`` of them.

        A corrupt experiment is skipped.
        """
        ...

    # ------------------------------------------------------------------ gate decisions

    def write_gate_decision(self, decision: GateDecision) -> None:
        """Store a gate decision once; ``GateDecisionAlreadyExistsError`` if the id is taken."""
        ...

    def get_gate_decision(self, decision_id: str) -> GateDecision:
        """``GateDecisionNotFoundError`` if missing, ``CorruptRecordError`` if unreadable."""
        ...

    def list_gate_decisions(
        self, limit: int = 50, *, gate_id: str | None = None
    ) -> list[GateDecision]:
        """Stored gate decisions, newest first, at most ``limit`` of them.

        A corrupt decision is skipped. ``gate_id`` keeps only that gate.
        """
        ...

    # ------------------------------------------------------------------ gate overrides

    def write_gate_override(self, override: GateOverride) -> None:
        """Store an override once. The decision it names must already be stored.

        ``GateOverrideAlreadyExistsError`` if the id is taken.
        ``GateDecisionNotFoundError`` if the decision is missing.
        The stored decision is left unchanged.
        """
        ...

    def get_gate_override(self, override_id: str) -> GateOverride:
        """``GateOverrideNotFoundError`` if missing, ``CorruptRecordError`` if unreadable."""
        ...

    def list_gate_overrides(self, limit: int = 50) -> list[GateOverride]:
        """Stored overrides, newest first, at most ``limit`` of them.

        A corrupt override is skipped.
        """
        ...

    # ------------------------------------------------------------------ judge calibration

    def write_judge_calibration(self, record: JudgeCalibrationRecord) -> None:
        """Store a calibration once; ``JudgeCalibrationAlreadyExistsError`` if the id is taken.

        ``state`` ``stale`` is derived when reading and must not be stored.
        """
        ...

    def get_judge_calibration(self, calibration_id: str) -> JudgeCalibrationRecord:
        """``JudgeCalibrationNotFoundError`` if missing, ``CorruptRecordError`` if unreadable."""
        ...

    def list_judge_calibrations(self, limit: int = 50) -> list[JudgeCalibrationRecord]:
        """Stored calibrations, newest first, at most ``limit`` of them.

        A corrupt calibration is skipped.
        """
        ...

    # ------------------------------------------------------------------ judge cache

    def get_cached_judgment(self, key: str) -> CachedJudgment | None:
        """The judgment cached under ``key`` (a sha256 hex digest); ``None`` if there is none.

        A corrupt entry counts as a miss.
        """
        ...

    def put_cached_judgment(self, key: str, judgment: CachedJudgment) -> None:
        """Cache a judgment. An entry already there is kept: identical keys judge alike."""
        ...

    # ------------------------------------------------------------------ benchmark results

    def write_benchmark_result(self, result: BenchmarkResult) -> None:
        """Store a result once; ``BenchmarkResultAlreadyExistsError`` if the id is taken."""
        ...

    def get_benchmark_result(self, result_id: str) -> BenchmarkResult:
        """``BenchmarkResultNotFoundError`` if missing, ``CorruptRecordError`` if unreadable."""
        ...
