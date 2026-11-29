"""Delete local runs that have aged past a retention window."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from agenttrust_core.store.base import ResultStore

__all__ = ["gc_runs"]


def gc_runs(store: ResultStore, *, days: int, now: datetime | None = None) -> tuple[str, ...]:
    """Delete runs that started more than ``days`` ago.

    A run that started exactly ``days`` ago stays, and so does a corrupt run, which
    has no start time. Returns the deleted run ids.
    """
    if days < 1:
        raise ValueError("days must be at least 1")
    moment = datetime.now(UTC) if now is None else now
    if moment.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    cutoff = moment - timedelta(days=days)
    removed: list[str] = []
    for summary in store.list_runs(limit=None):
        started = summary.started_at
        if started is None or started >= cutoff:
            continue
        store.delete_run(summary.run_id)
        removed.append(summary.run_id)
    return tuple(removed)
