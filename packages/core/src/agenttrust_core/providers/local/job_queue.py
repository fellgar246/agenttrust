"""``JobQueue`` in memory, for single-process runs and tests."""

from __future__ import annotations

import itertools
import json
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from pydantic import JsonValue

from agenttrust_core.errors import LeaseExpiredError, QueueError
from agenttrust_core.models.ids import new_id
from agenttrust_core.providers.base import Lease

__all__ = ["InMemoryJobQueue"]

Clock = Callable[[], datetime]


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass
class _Job:
    job_id: str
    queue: str
    payload: str
    """JSON text: a queue holds serialized messages, never live objects."""
    sequence: int
    available_at: datetime
    deliveries: int = 0
    token: str | None = None
    expires_at: datetime | None = None
    done: bool = False


class InMemoryJobQueue:
    """Thread-safe work queue with leases and at-least-once delivery.

    - ``enqueue`` with a known ``job_id`` is a no-op, also after the job was acked.
    - ``reserve`` hands out ready jobs in enqueue order. A lease that is not acked or
      extended before it expires returns the job to the queue; the next delivery has
      ``attempt + 1`` and the old lease can no longer ack, nack or extend.
    - Payloads must be JSON; each delivery gets its own copy.
    - The clock is injectable so tests can move time without sleeping; ``wait_s`` in
      ``reserve`` always waits in real time.

    Nothing is persisted and the queue does not cross process boundaries.
    """

    def __init__(self, *, clock: Clock | None = None) -> None:
        self._clock = clock or _utc_now
        self._jobs: dict[str, _Job] = {}
        self._sequence = itertools.count()
        self._ready = threading.Condition()

    # ------------------------------------------------------------------ helpers

    def _now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def _reclaim_expired(self, now: datetime) -> None:
        for job in self._jobs.values():
            if job.token is not None and job.expires_at is not None and job.expires_at <= now:
                job.token = None
                job.expires_at = None

    def _held(self, lease: Lease) -> _Job:
        """The job ``lease`` still holds; ``LeaseExpiredError`` if it lost it."""
        self._reclaim_expired(self._now())
        job = self._jobs.get(lease.job_id)
        if job is None or job.done or job.token is None or job.token != lease.token:
            raise LeaseExpiredError(f"the lease on job {lease.job_id!r} is no longer held")
        return job

    def _lease(self, job: _Job, now: datetime, visibility_timeout_s: float) -> Lease:
        job.deliveries += 1
        job.token = secrets.token_urlsafe(16)
        job.expires_at = now + timedelta(seconds=visibility_timeout_s)
        return Lease(
            job_id=job.job_id,
            queue=job.queue,
            payload=json.loads(job.payload),
            attempt=job.deliveries,
            expires_at=job.expires_at,
            token=job.token,
        )

    def _next_ready(self, queue: str, now: datetime) -> _Job | None:
        ready = [
            job
            for job in self._jobs.values()
            if job.queue == queue and not job.done and job.token is None and job.available_at <= now
        ]
        return min(ready, key=lambda job: (job.available_at, job.sequence), default=None)

    # ------------------------------------------------------------------ JobQueue

    def enqueue(
        self,
        queue: str,
        payload: JsonValue,
        *,
        job_id: str | None = None,
        delay_s: float = 0,
    ) -> str:
        if not queue:
            raise QueueError("queue name must not be empty")
        if delay_s < 0:
            raise QueueError("delay_s must not be negative")
        try:
            serialized = json.dumps(payload, allow_nan=False)
        except (TypeError, ValueError) as error:
            raise QueueError(f"job payload is not JSON: {error}") from None
        with self._ready:
            job_id = job_id or new_id("job")
            if job_id not in self._jobs:
                self._jobs[job_id] = _Job(
                    job_id=job_id,
                    queue=queue,
                    payload=serialized,
                    sequence=next(self._sequence),
                    available_at=self._now() + timedelta(seconds=delay_s),
                )
                self._ready.notify_all()
            return job_id

    def reserve(
        self,
        queue: str,
        *,
        visibility_timeout_s: float = 300,
        wait_s: float = 0,
    ) -> Lease | None:
        if visibility_timeout_s <= 0:
            raise QueueError("visibility_timeout_s must be positive")
        deadline = time.monotonic() + max(wait_s, 0)
        with self._ready:
            while True:
                now = self._now()
                self._reclaim_expired(now)
                job = self._next_ready(queue, now)
                if job is not None:
                    return self._lease(job, now, visibility_timeout_s)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                # Wake up on enqueue/nack, or poll so delayed and expired jobs show up.
                self._ready.wait(min(remaining, 0.05))

    def ack(self, lease: Lease) -> None:
        with self._ready:
            job = self._held(lease)
            job.done = True
            job.token = None
            job.expires_at = None

    def nack(self, lease: Lease, *, requeue: bool = True, delay_s: float = 0) -> None:
        if delay_s < 0:
            raise QueueError("delay_s must not be negative")
        with self._ready:
            job = self._held(lease)
            job.token = None
            job.expires_at = None
            if requeue:
                job.available_at = self._now() + timedelta(seconds=delay_s)
                self._ready.notify_all()
            else:
                job.done = True

    def extend(self, lease: Lease, seconds: float) -> Lease:
        if seconds <= 0:
            raise QueueError("seconds must be positive")
        with self._ready:
            job = self._held(lease)
            job.expires_at = self._now() + timedelta(seconds=seconds)
            return lease.model_copy(update={"expires_at": job.expires_at})
