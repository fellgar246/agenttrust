"""Resume a stored run from the trials that already finished.

The plan is rebuilt from the stored seed and ``Run.selection``. A trial that already
has a record is skipped. Its identity is the suite, case, attempt and seed, so a
clean trial and an attacked trial that share a case and attempt stay distinct.
The commit recorded on the agent version is not part of the comparison: matching
config hashes are enough.

A recording run keeps recording. Cassette files may differ, because recording
replaces them. A replay run requires the same cassette lock digest.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import HarnessError, ObjectExistsError, ObjectNotFoundError
from agenttrust_core.harness.planning import CaseFilter, RunPlan
from agenttrust_core.models.domain import Run, RunManifest, RunSelection, TrialRecord
from agenttrust_core.models.enums import RunStatus, RunStopReason
from agenttrust_core.models.ids import is_valid_id
from agenttrust_core.store.base import ResultStore
from agenttrust_core.store.blob import BlobResultStore
from agenttrust_core.store.layout import run_prefix
from agenttrust_core.store.status import STALE_AFTER, observed_status

__all__ = [
    "ResumeBusyError",
    "claim_resume",
    "config_changes",
    "delete_orphan_files",
    "drop_finished",
    "filter_of",
    "release_resume",
    "resume_block",
    "touch_resume_lock",
    "trial_identity",
]

_LOCK = "resume.lock"
"""Held while a resume is in progress. A holder that stops heartbeating can be replaced."""


class ResumeBusyError(HarnessError):
    """Another process already holds this run's resume lock."""

    code = "harness.resume_busy"


def filter_of(selection: RunSelection) -> CaseFilter:
    """The case filter stored with the run."""
    return CaseFilter(
        suites=frozenset(selection.suites),
        cases=frozenset(selection.cases),
        tags=frozenset(selection.tags),
        min_severity=selection.min_severity,
    )


def trial_identity(
    suite: str, case_id: str, attempt: int, seed: int | None
) -> tuple[str, str, int, int | None]:
    """The part of a trial the plan can rebuild. The trial id is not part of it."""
    return (suite, case_id, attempt, seed)


def drop_finished(plan: RunPlan, records: tuple[TrialRecord, ...] | list[TrialRecord]) -> RunPlan:
    """The same plan without trials that already have a record."""
    done = {
        trial_identity(
            record.trial.suite, record.trial.test_case_id, record.trial.attempt, record.trial.seed
        )
        for record in records
    }
    kept = tuple(
        trial
        for trial in plan.trials
        if trial_identity(trial.suite, trial.case.id, trial.attempt, trial.seed) not in done
    )
    return plan.model_copy(update={"trials": kept})


def resume_block(run: Run, now: datetime) -> tuple[str, dict[str, str]] | None:
    """Why ``run`` cannot be resumed, as a message key and its values.

    ``None`` means the run may be resumed: it is interrupted, or it was closed
    because it was cancelled, ran out of time, or spent its budget.
    """
    values = {"run_id": run.id}
    if run.selection is None:
        return "run.resume.old", values
    observed = observed_status(run, now)
    if observed is RunStatus.RUNNING:
        last = run.heartbeat_at or run.started_at
        ready = (last + STALE_AFTER).astimezone(UTC)
        return "run.resume.running", {**values, "when": ready.strftime("%Y-%m-%d %H:%M:%S UTC")}
    if observed is RunStatus.INTERRUPTED:
        return None
    if run.stop_reason is RunStopReason.FAIL_FAST:
        return "run.resume.fail_fast", values
    if run.status is RunStatus.CANCELLED and run.stop_reason is RunStopReason.CANCELLED:
        return None
    if run.status is RunStatus.COMPLETED and run.stop_reason in {
        RunStopReason.BUDGET,
        RunStopReason.RUN_TIMEOUT,
    }:
        return None
    if observed is RunStatus.COMPLETED:
        return "run.resume.completed", values
    if observed is RunStatus.FAILED:
        return "run.resume.failed", values
    return "run.resume.closed", {**values, "status": observed.value}


def config_changes(project: LoadedProject, manifest: RunManifest) -> tuple[str, ...]:
    """Names of stored configuration that no longer matches ``project``.

    The agent's git commit is ignored. Hashes of the agent, the suites this run
    used, its campaigns, attacks and policy sets, and the sandbox profile, are
    compared. A policy set added since the run is a change, because the run
    would enforce it. A campaign the run did not use is not.
    """
    hashes = project.hashes
    if hashes is None:
        raise ValueError("the project has no config hashes; load it without errors first")
    run = manifest.run
    changes: list[str] = []
    if manifest.agent_version.config_hash != hashes.agent:
        changes.append("agent")
    for ref in run.suite_versions:
        if hashes.suites.get(ref.name) != ref.config_hash:
            changes.append(f"suite {ref.name}")
    for name, digest in sorted(run.campaign_versions.items()):
        if hashes.campaigns.get(name) != digest:
            changes.append(f"campaign {name}")
    for attack_id, digest in sorted(run.attack_versions.items()):
        if hashes.attacks.get(attack_id) != digest:
            changes.append(f"attack {attack_id}")
    stored_policies = run.policy_set_versions
    current_policies = hashes.policy_sets
    for name in sorted(set(stored_policies) | set(current_policies)):
        if stored_policies.get(name) != current_policies.get(name):
            changes.append(f"policy set {name}")
    if project.manifest.sandbox.profile != run.sandbox_profile:
        changes.append("sandbox profile")
    return tuple(changes)


def _lock_key(run_id: str) -> str:
    return run_prefix(run_id) + _LOCK


def _replaced_key(run_id: str, stale: bytes) -> str:
    """Marker that only one caller can create for a given stale lock."""
    digest = hashlib.sha256(stale).hexdigest()[:16]
    return run_prefix(run_id) + f"{_LOCK}.replaced-{digest}"


def _body(now: datetime, holder: str) -> bytes:
    """The lock's content: when it was last refreshed, then who holds it."""
    return f"{now.astimezone(UTC).isoformat()}\n{holder}".encode()


def _read_lock(store: BlobResultStore, run_id: str) -> bytes | None:
    try:
        return store.objects.get(_lock_key(run_id))
    except ObjectNotFoundError:
        return None


def _lock_time(raw: bytes) -> datetime | None:
    stamp = raw.decode(errors="replace").split("\n", 1)[0]
    try:
        found = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if found.tzinfo is None:
        return None
    return found.astimezone(UTC)


def claim_resume(store: BlobResultStore, run_id: str, now: datetime) -> None:
    """Take the resume lock, or raise ``ResumeBusyError`` when a live holder has it.

    A lock older than ``STALE_AFTER`` belonged to a process that stopped updating
    it, and is replaced. Before replacing it, the caller creates a marker named
    after the stale content. Only one caller can create that marker, so two
    callers that found the same stale lock cannot both take it over.
    """
    key = _lock_key(run_id)
    payload = _body(now, secrets.token_hex(8))
    try:
        store.objects.put(key, payload, content_type="text/plain", if_absent=True)
        return
    except ObjectExistsError:
        pass
    raw = _read_lock(store, run_id)
    if raw is not None:
        held = _lock_time(raw)
        if held is None or now.astimezone(UTC) - held <= STALE_AFTER:
            raise ResumeBusyError(run_id)
        try:
            store.objects.put(
                _replaced_key(run_id, raw), b"", content_type="text/plain", if_absent=True
            )
        except ObjectExistsError:
            raise ResumeBusyError(run_id) from None
        store.objects.delete(key)
    try:
        store.objects.put(key, payload, content_type="text/plain", if_absent=True)
    except ObjectExistsError:
        raise ResumeBusyError(run_id) from None


def release_resume(store: BlobResultStore, run_id: str) -> None:
    """Drop the resume lock. Missing is fine: the run may never have taken one."""
    store.objects.delete(_lock_key(run_id))


def touch_resume_lock(store: ResultStore, run_id: str, now: datetime) -> None:
    """Refresh the lock while this process is the one resuming the run.

    A store without an object backend, or a run that is not being resumed, is left
    alone. The heartbeat calls this so a long resume is not treated as abandoned.
    The holder recorded in the lock is kept.
    """
    objects = getattr(store, "objects", None)
    if objects is None:
        return
    key = _lock_key(run_id)
    try:
        raw = objects.get(key)
    except ObjectNotFoundError:
        return
    holder = raw.decode(errors="replace").partition("\n")[2]
    objects.put(key, _body(now, holder), content_type="text/plain")


def delete_orphan_files(store: BlobResultStore, run_id: str) -> None:
    """Delete traces and artifacts whose trial has no record.

    A trial writes its trace before its record. A kill between the two leaves
    files under a trial id the report never reads. The resumed trial uses a new
    id, so those files would not be scored, but they would stay on disk. ``gc``
    deletes whole runs, not these leftovers.
    """
    kept = {record.trial.id for record in store.iter_trials(run_id)}
    prefix = run_prefix(run_id)
    for info in store.objects.list(prefix):
        relative = info.key[len(prefix) :]
        trial_id = _orphan_trial(relative)
        if trial_id is not None and trial_id not in kept:
            store.objects.delete(info.key)


def _orphan_trial(relative: str) -> str | None:
    if relative.startswith("traces/") and relative.endswith(".jsonl"):
        trial_id = relative.removeprefix("traces/").removesuffix(".jsonl")
    elif relative.startswith("artifacts/"):
        parts = relative.split("/")
        trial_id = parts[1] if len(parts) > 1 else ""
    else:
        return None
    if is_valid_id(trial_id, "trl"):
        return trial_id
    return None
