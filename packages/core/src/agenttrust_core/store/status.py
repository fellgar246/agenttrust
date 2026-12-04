"""A run's status as a reader sees it.

``interrupted`` is never stored. A run left ``running`` because its process ended
without a final update is ``interrupted`` once its last heartbeat is older than
``STALE_AFTER``. The manifest on disk stays ``running``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from agenttrust_core.models.domain import Run
from agenttrust_core.models.enums import RunStatus

__all__ = [
    "HEARTBEAT_INTERVAL",
    "STALE_AFTER",
    "observed_status",
    "status_text",
    "unfinished_reason",
]

HEARTBEAT_INTERVAL = timedelta(seconds=30)
"""How often a live run rewrites ``heartbeat_at``."""

STALE_AFTER = timedelta(minutes=5)
"""A ``running`` run with no heartbeat newer than this is ``interrupted``."""

_INTERRUPTED = "interrupted; the process ended without closing the run, so run it again"


def observed_status(run: Run, now: datetime) -> RunStatus:
    """The status to display or decide on at ``now``.

    Only a stored ``running`` run can become ``interrupted``, and only when its last
    beat (``heartbeat_at``, or ``started_at`` when the run never wrote one) is older
    than ``STALE_AFTER``. A beat exactly ``STALE_AFTER`` old is still ``running``.
    ``completed``, ``failed`` and ``cancelled`` stay as stored.
    """
    if run.status is not RunStatus.RUNNING:
        return run.status
    last = run.heartbeat_at or run.started_at
    if now - last > STALE_AFTER:
        return RunStatus.INTERRUPTED
    return run.status


def status_text(run: Run, now: datetime | None = None) -> str:
    """The observed status, with a hint when the process ended without closing the run."""
    status = observed_status(run, _moment(now))
    if status is RunStatus.INTERRUPTED:
        return _INTERRUPTED
    return status.value


def unfinished_reason(run: Run, *, requirement: str, now: datetime | None = None) -> str | None:
    """Why ``run`` cannot be used, or ``None`` when it completed.

    ``requirement`` is the clause after the semicolon, such as
    ``only a completed run can be checked``.
    """
    moment = _moment(now)
    if observed_status(run, moment) is RunStatus.COMPLETED:
        return None
    return f"run {run.id} is {status_text(run, moment)}; {requirement}"


def _moment(now: datetime | None) -> datetime:
    return datetime.now(UTC) if now is None else now
