"""Delete local runs that have aged past a retention window."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from agenttrust_core.models.enums import RunStatus
from agenttrust_core.store.base import ResultStore

__all__ = ["GcResult", "gc_runs"]


@dataclass(frozen=True, slots=True)
class GcResult:
    """What ``gc_runs`` did."""

    deleted: tuple[str, ...]
    """Run ids that were deleted."""
    kept_tagged: tuple[tuple[str, str], ...]
    """``(run id, tag)`` of old runs that stayed because a tag points to them."""


def gc_runs(store: ResultStore, *, days: int, now: datetime | None = None) -> GcResult:
    """Delete runs that started more than ``days`` ago.

    A run that started exactly ``days`` ago stays, and so does a corrupt run, which
    has no start time. A run that is still ``running`` stays too, even when it started
    before the window: its heartbeat is fresh, so the process may still be writing it.
    A run observed as ``interrupted`` is deleted like any other finished run. A run a
    tag points to stays: a tag is usually a gate baseline, and deleting its run would
    leave the tag naming nothing.

    Liveness uses the status ``list_runs`` observed with the store's clock, so that
    clock and ``now`` should be the same moment.
    """
    if days < 1:
        raise ValueError("days must be at least 1")
    moment = datetime.now(UTC) if now is None else now
    if moment.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    cutoff = moment - timedelta(days=days)
    tags: dict[str, str] = {}
    for tag, run_id in sorted(store.list_tags()):
        tags.setdefault(run_id, tag)
    removed: list[str] = []
    kept: list[tuple[str, str]] = []
    for summary in store.list_runs(limit=None):
        started = summary.started_at
        if started is None or started >= cutoff or summary.status is RunStatus.RUNNING:
            continue
        if summary.run_id in tags:
            kept.append((summary.run_id, tags[summary.run_id]))
            continue
        store.delete_run(summary.run_id)
        removed.append(summary.run_id)
    return GcResult(deleted=tuple(removed), kept_tagged=tuple(kept))
