"""The run orchestrator: plan, execute trials concurrently, aggregate and close the run.

The orchestrator is ``asyncio``; the ports and the store are synchronous and run in
worker threads, at most ``concurrency`` trials at a time. A trial that has started
always finishes (with its sandbox teardown). Setting ``stop`` cancels the run. Fail-fast
and the run timeout stop new trials and complete the run with a stop reason.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable, Sequence
from contextlib import suppress
from datetime import UTC, datetime
from decimal import Decimal
from typing import Annotated, Final, Literal, Protocol

from pydantic import Field

from agenttrust_core.config.hashing import ProjectHashes
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.environment import ci_provider, git_info, run_env
from agenttrust_core.harness.metrics import add_cost, aggregate, cost_summary, trial_counts
from agenttrust_core.harness.pipeline import HarnessComponents, TrialRunner
from agenttrust_core.harness.planning import (
    CaseFilter,
    PlannedTrial,
    RunPlan,
    last_failed_filter,
    plan_run,
)
from agenttrust_core.harness.resume import touch_resume_lock
from agenttrust_core.logging import get_logger
from agenttrust_core.models.base import ATModel, Money, Sha256Digest
from agenttrust_core.models.config.quarantine import QuarantineEntry
from agenttrust_core.models.domain import (
    Run,
    RunManifest,
    RunSelection,
    SuiteVersionRef,
    TrialRecord,
)
from agenttrust_core.models.enums import RunStatus, RunStopReason, RunTrigger, TrialStatus
from agenttrust_core.models.ids import RunId
from agenttrust_core.store.base import ResultStore, RunUpdate
from agenttrust_core.store.snapshot import config_snapshot, write_config_snapshot
from agenttrust_core.store.status import HEARTBEAT_INTERVAL

_log = get_logger("harness")

__all__ = [
    "MAX_ERROR_FRACTION",
    "RunObserver",
    "RunOptions",
    "execute_run",
    "start_run",
]

MAX_ERROR_FRACTION: Final = 0.2
"""A run whose trials end in ``error`` more often than this is ``failed``: it did not measure."""


class RunOptions(ATModel):
    filter: CaseFilter = Field(default_factory=CaseFilter)
    seed: int | None = None
    concurrency: Annotated[int, Field(ge=1, le=64)] = 4
    trigger: RunTrigger = RunTrigger.LOCAL
    baseline_of: RunId | None = None
    """Set when this run is a fresh baseline of a candidate."""
    extends: RunId | None = None
    """Set when this run continues the attempts of another run."""
    unsafe_local: bool = False
    fail_fast: bool = False
    """Stop starting trials after the first ``failed`` or ``timeout`` trial."""
    run_timeout_s: Annotated[float, Field(gt=0)] | None = None
    """Stop starting trials after this many seconds. Trials already running finish."""
    budget_usd: Money | None = None
    """Stop starting trials once the accumulated cost reaches this many US dollars."""
    budget_tokens: Annotated[int, Field(gt=0)] | None = None
    """Stop starting trials once input and output tokens together reach this count."""
    replay: bool = False
    """Recorded model calls are not charged, so the budgets above are not applied."""
    retries: Annotated[int, Field(ge=0, le=10)] = 2
    """Extra tries after a retryable platform error. Each try opens a new sandbox session."""
    last_failed: bool = False
    """Plan only cases that failed, or whose attack succeeded, in the last completed run."""
    cassettes_lock: Sha256Digest | None = None
    """Digest of the cassette lock a replay checked before the run started."""
    without_policies: bool = False
    """Run with no guard and no policy check, to measure what the policies change."""
    model_mode: Literal["live", "replay", "record"] = "live"
    """How the model gateway serves this run. Stored so a resume uses the same mode."""
    campaigns: tuple[str, ...] = ()
    """Campaigns included in the plan, in the order they were requested."""
    include_suites: bool = True
    """Whether the plan contains the clean suite trials as well as the campaigns."""
    quarantine: tuple[QuarantineEntry, ...] | None = None
    """Override the project quarantine with the base run snapshot for an extension."""
    budget_already_usd: Money = Decimal(0)
    """Cost already stored, ignored by a resume budget. A new run leaves this at zero."""
    budget_already_tokens: Annotated[int, Field(ge=0)] = 0
    """Tokens already stored, ignored by a resume token budget."""


class RunObserver(Protocol):
    """Progress callbacks, called from the orchestrator thread one at a time."""

    def run_started(self, plan: RunPlan) -> None: ...

    def trial_finished(self, record: TrialRecord) -> None: ...

    def run_finished(self, manifest: RunManifest) -> None: ...


def _now() -> datetime:
    return datetime.now(UTC)


def _start_heartbeat(
    store: ResultStore, run_id: str, interval: float
) -> tuple[threading.Event, threading.Thread]:
    done = threading.Event()
    thread = threading.Thread(
        target=_beat,
        name=f"agenttrust-heartbeat-{run_id}",
        args=(store, run_id, interval, done),
        daemon=True,
    )
    thread.start()
    return done, thread


def _stop_heartbeat(done: threading.Event, thread: threading.Thread) -> None:
    """Wake the heartbeat thread and wait for it, so the close is not delayed by a sleep."""
    done.set()
    thread.join()


def _beat(store: ResultStore, run_id: str, interval: float, done: threading.Event) -> None:
    """Rewrite ``heartbeat_at`` until ``done`` is set. A write error is logged once."""
    logged = False
    while not done.wait(interval):
        try:
            store.update_run(run_id, RunUpdate(heartbeat_at=_now()))
            touch_resume_lock(store, run_id, _now())
        except Exception as error:
            if not logged:
                _log.warning("could not write the heartbeat for run %s: %s", run_id, error)
                logged = True


def _recorded_versions(
    plan: RunPlan, hashes: ProjectHashes
) -> tuple[dict[str, str], dict[str, str]]:
    """Campaigns the plan runs, and the attacks those campaigns planned."""
    campaign_names = sorted({trial.campaign for trial in plan.trials if trial.campaign is not None})
    attack_ids = sorted(
        {
            trial.case.attack_ref
            for trial in plan.trials
            if trial.campaign is not None and trial.case.attack_ref is not None
        }
    )
    return (
        {name: hashes.campaigns[name] for name in campaign_names},
        {attack_id: hashes.attacks[attack_id] for attack_id in attack_ids},
    )


def _selection(options: RunOptions) -> RunSelection:
    """The plan inputs to store, so a later resume rebuilds this run."""
    mode = options.model_mode
    if options.replay and mode == "live":
        mode = "replay"
    return RunSelection(
        suites=tuple(sorted(options.filter.suites)),
        cases=tuple(sorted(options.filter.cases)),
        tags=tuple(sorted(options.filter.tags)),
        min_severity=options.filter.min_severity,
        campaigns=tuple(options.campaigns),
        include_suites=options.include_suites,
        model_mode=mode,
    )


def start_run(
    project: LoadedProject, store: ResultStore, plan: RunPlan, options: RunOptions
) -> RunManifest:
    """Store the new run (``running``) with the snapshot of its configuration."""
    hashes = project.hashes
    if hashes is None:
        raise ValueError("the project has no config hashes; load it without errors first")
    snapshot = config_snapshot(project)
    started = _now()
    campaigns, attacks = _recorded_versions(plan, hashes)
    quarantine = options.quarantine
    if quarantine is None:
        quarantine = (
            tuple(
                entry
                for entry in project.quarantine.model.entries
                if entry.agent_config_hash == hashes.agent
            )
            if project.quarantine is not None
            else ()
        )
    run = Run(
        id=plan.run_id,
        quarantine=quarantine,
        project=project.manifest.project,
        agent_version_id=plan.agent_version.id,
        suite_versions=tuple(
            SuiteVersionRef(name=suite.name, config_hash=suite.config_hash) for suite in plan.suites
        ),
        policy_set_versions=dict(hashes.policy_sets),
        gate_versions=dict(hashes.gates),
        campaign_versions=campaigns,
        attack_versions=attacks,
        sandbox_profile=project.manifest.sandbox.profile,
        seed=plan.seed,
        cassettes_lock=options.cassettes_lock,
        status=RunStatus.RUNNING,
        trigger=options.trigger,
        baseline_of=options.baseline_of,
        extends=options.extends,
        started_at=started,
        heartbeat_at=started,
        env=run_env(root=project.root),
        planned_trials=len(plan.trials),
        policies_disabled=options.without_policies,
        selection=_selection(options),
    )
    manifest = RunManifest(
        run=run, agent_version=plan.agent_version, suites=plan.suites, config_snapshot=snapshot
    )
    store.create_run(manifest)
    write_config_snapshot(store, plan.run_id, project)
    return manifest


def _count(record: TrialRecord) -> Callable[[RunManifest], RunUpdate]:
    """A ``update_run`` function that adds one finished trial to the counts and cost."""

    def update(manifest: RunManifest) -> RunUpdate:
        counts, cost, trial = manifest.run.counts, manifest.run.cost, record.trial
        field = {
            TrialStatus.PASSED: "passed",
            TrialStatus.FAILED: "failed",
            TrialStatus.ERROR: "error",
            TrialStatus.TIMEOUT: "timeout",
        }[trial.status]
        return RunUpdate(
            heartbeat_at=_now(),
            counts=counts.model_copy(
                update={"total": counts.total + 1, field: getattr(counts, field) + 1}
            ),
            cost=add_cost(cost, record),
        )

    return update


async def _expire(seconds: float, mark: Callable[[RunStopReason], None]) -> None:
    await asyncio.sleep(seconds)
    mark(RunStopReason.RUN_TIMEOUT)


async def _execute(
    plan: RunPlan,
    store: ResultStore,
    runner: TrialRunner,
    options: RunOptions,
    stop: threading.Event,
    observer: RunObserver | None,
) -> tuple[list[TrialRecord], RunStopReason | None]:
    slots = asyncio.Semaphore(options.concurrency)
    records: list[TrialRecord] = []
    halt = asyncio.Event()
    reason: dict[str, RunStopReason] = {}

    def mark(why: RunStopReason) -> None:
        reason.setdefault("why", why)
        halt.set()

    def run_and_count(trial: PlannedTrial) -> TrialRecord | None:
        if _budget_hit(store, plan.run_id, options):
            return None
        record = runner.run(trial)
        store.update_run(plan.run_id, _count(record))
        return record

    async def one(trial: PlannedTrial) -> None:
        async with slots:
            if stop.is_set() or halt.is_set():
                return
            record = await asyncio.to_thread(run_and_count, trial)
            if record is None:
                mark(RunStopReason.BUDGET)
                return
            records.append(record)
            if options.fail_fast and record.trial.status in {
                TrialStatus.FAILED,
                TrialStatus.TIMEOUT,
            }:
                mark(RunStopReason.FAIL_FAST)
            if observer is not None:
                observer.trial_finished(record)

    limit = options.run_timeout_s
    timeout_task = asyncio.create_task(_expire(limit, mark)) if limit is not None else None
    try:
        async with asyncio.TaskGroup() as group:
            for trial in plan.trials:
                group.create_task(one(trial))
    finally:
        if timeout_task is not None:
            timeout_task.cancel()
            with suppress(asyncio.CancelledError):
                await timeout_task
    return records, reason.get("why")


def _budget_hit(store: ResultStore, run_id: str, options: RunOptions) -> bool:
    """Whether finished trials already spent the cost or token budget.

    The read runs inside ``update_run``, under the same lock as the cost update, so
    concurrent trials see one accumulated total. A replay is never over budget.
    """
    if options.replay or (options.budget_usd is None and options.budget_tokens is None):
        return False
    hit = False

    def look(manifest: RunManifest) -> RunUpdate:
        nonlocal hit
        cost = manifest.run.cost
        usd_spent = cost.total_usd - options.budget_already_usd
        usd_hit = options.budget_usd is not None and usd_spent >= options.budget_usd
        spent = cost.input_tokens + cost.output_tokens - options.budget_already_tokens
        token_hit = options.budget_tokens is not None and spent >= options.budget_tokens
        hit = usd_hit or token_hit
        return RunUpdate()

    store.update_run(run_id, look)
    return hit


def _final_status(records: Sequence[TrialRecord]) -> RunStatus:
    counts = trial_counts(records)
    if counts.total and counts.error / counts.total > MAX_ERROR_FRACTION:
        return RunStatus.FAILED
    return RunStatus.COMPLETED


def execute_run(
    project: LoadedProject,
    store: ResultStore,
    components: HarnessComponents,
    options: RunOptions | None = None,
    *,
    observer: RunObserver | None = None,
    stop: threading.Event | None = None,
    plan: RunPlan | None = None,
    heartbeat_interval: float | None = None,
    resume: bool = False,
    metric_plan: RunPlan | None = None,
) -> RunManifest:
    """Plan and execute a run, then store its metrics and final status.

    ``plan`` skips planning. A fresh baseline passes the plan it built from the
    candidate's cases, attempts and seed. ``resume`` continues a stored run:
    ``plan`` is the trials still to run, and ``metric_plan`` is the full rebuilt
    plan used for tag metrics and the planned count. While the run is open, a daemon thread
    rewrites ``heartbeat_at`` every ``heartbeat_interval`` seconds (default 30). The
    thread is stopped before the final status is stored, including when the run
    fails or is cancelled.

    Raises:
        InvalidFilterError, EmptyPlanError: the filters select nothing usable.
        UnsafeProfileError, SandboxUnavailableError: the sandbox cannot run this project
            (checked before the run is created).
        OSError: the result store cannot be written; the run is closed as ``failed``
            when possible.
    """
    options = options or RunOptions()
    stop = stop or threading.Event()
    interval = (
        HEARTBEAT_INTERVAL.total_seconds() if heartbeat_interval is None else heartbeat_interval
    )
    if interval <= 0:
        raise ValueError("heartbeat_interval must be positive")
    components.sandbox.check(
        project.manifest.sandbox.profile,
        ci=ci_provider() is not None,
        unsafe_local=options.unsafe_local,
    )
    if plan is None:
        if resume:
            raise ValueError("resume requires the rebuilt plan")
        selection = options.filter
        if options.last_failed:
            selection, _reason = last_failed_filter(selection, project, store)
        plan = plan_run(project, filter=selection, seed=options.seed, git=git_info(project.root))
    if resume:
        _open_resume(store, plan.run_id)
    else:
        start_run(project, store, plan, options)
    if observer is not None:
        observer.run_started(plan)
    runner = TrialRunner(
        project,
        store,
        components,
        unsafe_local=options.unsafe_local,
        retries=options.retries,
        policies=not options.without_policies,
    )
    pulse, beater = _start_heartbeat(store, plan.run_id, interval)
    try:
        records, halted = asyncio.run(_execute(plan, store, runner, options, stop, observer))
    except BaseException as failure:
        _stop_heartbeat(pulse, beater)
        stop.set()
        interrupted = _interrupted(failure)
        _close(
            store,
            plan.run_id,
            RunStatus.CANCELLED if interrupted else RunStatus.FAILED,
            RunStopReason.CANCELLED if interrupted else None,
        )
        if isinstance(failure, BaseExceptionGroup) and len(failure.exceptions) == 1:
            raise failure.exceptions[0] from None
        raise
    _stop_heartbeat(pulse, beater)
    if resume:
        ordered = sorted(store.iter_trials(plan.run_id), key=lambda record: record.trial.id)
        stored_total = store.get_run(plan.run_id).run.planned_trials
        full = metric_plan or plan
        planned = stored_total if stored_total is not None else len(full.trials)
    else:
        ordered = sorted(records, key=lambda record: record.trial.id)
        full = plan
        planned = len(plan.trials)
    status, stop_reason = _outcome(ordered, planned, stop, halted)
    manifest = store.update_run(
        plan.run_id,
        RunUpdate(
            status=status,
            finished_at=_now(),
            heartbeat_at=_now(),
            metrics=aggregate(ordered, components.hooks, seed=plan.seed, tags=_case_tags(full)),
            counts=trial_counts(ordered),
            cost=cost_summary(ordered),
            stop_reason=stop_reason,
            model_resolved_name=_resolved_name(ordered),
            clear_stop_reason=resume and stop_reason is None,
        ),
    )
    if observer is not None:
        observer.run_finished(manifest)
    return manifest


def _open_resume(store: ResultStore, run_id: str) -> None:
    """Mark a stored run running again and record this resume."""
    current = store.get_run(run_id)
    moment = _now()
    store.update_run(
        run_id,
        RunUpdate(
            status=RunStatus.RUNNING,
            heartbeat_at=moment,
            resumptions=(*current.run.resumptions, moment),
            clear_finished_at=True,
            clear_stop_reason=True,
        ),
    )


def _resolved_name(records: Sequence[TrialRecord]) -> str | None:
    """The first exact model version a trial reported, in trial-id order."""
    for record in records:
        if record.trial.model_resolved_name:
            return record.trial.model_resolved_name
    return None


def _case_tags(plan: RunPlan) -> dict[tuple[str, str], tuple[str, ...]]:
    """Tags of each planned case, keyed by suite and case id."""
    tags: dict[tuple[str, str], tuple[str, ...]] = {}
    for trial in plan.trials:
        tags.setdefault((trial.suite, trial.case.id), tuple(trial.case.tags))
    return tags


def _outcome(
    records: Sequence[TrialRecord],
    planned: int,
    stop: threading.Event,
    halted: RunStopReason | None,
) -> tuple[RunStatus, RunStopReason | None]:
    """Status and stop reason. A signal wins over fail-fast and the run timeout."""
    incomplete = len(records) < planned
    if stop.is_set() and incomplete:
        return RunStatus.CANCELLED, RunStopReason.CANCELLED
    if halted is not None:
        return RunStatus.COMPLETED, halted
    return _final_status(records), None


def _interrupted(failure: BaseException) -> bool:
    if isinstance(failure, KeyboardInterrupt | asyncio.CancelledError):
        return True
    if isinstance(failure, BaseExceptionGroup):
        return any(_interrupted(item) for item in failure.exceptions)
    return False


def _close(
    store: ResultStore, run_id: str, status: RunStatus, stop_reason: RunStopReason | None = None
) -> None:
    """Best-effort close after an exception; the original exception matters more."""
    with suppress(Exception):
        store.update_run(
            run_id, RunUpdate(status=status, finished_at=_now(), stop_reason=stop_reason)
        )
