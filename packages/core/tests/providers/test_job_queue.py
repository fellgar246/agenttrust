"""``InMemoryJobQueue``: the shared contract plus ordering, waiting and validation."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone

import pytest

from agenttrust_core.errors import LeaseExpiredError, QueueError
from agenttrust_core.models.ids import is_valid_id
from agenttrust_core.providers import JobQueue, Lease
from agenttrust_core.providers.local import InMemoryJobQueue
from agenttrust_core.testing.clock import ManualClock
from agenttrust_core.testing.contracts import JobQueueContract


class TestInMemoryJobQueueContract(JobQueueContract):
    @pytest.fixture
    def clock(self) -> ManualClock:
        return ManualClock()

    @pytest.fixture
    def queue(self, clock: ManualClock) -> JobQueue:
        return InMemoryJobQueue(clock=clock)

    @pytest.fixture
    def advance(self, clock: ManualClock) -> Callable[[float], None]:
        return clock.advance


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
def queue(clock: ManualClock) -> InMemoryJobQueue:
    return InMemoryJobQueue(clock=clock)


def _reserve(queue: InMemoryJobQueue, name: str = "q", **kwargs: float) -> Lease:
    lease = queue.reserve(name, **kwargs)
    assert lease is not None
    return lease


def test_generated_job_ids(queue: InMemoryJobQueue) -> None:
    job_id = queue.enqueue("q", None)
    assert is_valid_id(job_id, "job")
    assert _reserve(queue).payload is None


def test_ready_jobs_come_out_in_enqueue_order(queue: InMemoryJobQueue, clock: ManualClock) -> None:
    queue.enqueue("q", "delayed", delay_s=5)
    for n in range(3):
        queue.enqueue("q", n)
    assert [_reserve(queue).payload for _ in range(3)] == [0, 1, 2]
    clock.advance(5)
    assert _reserve(queue).payload == "delayed"


def test_requeued_job_waits_for_its_delay(queue: InMemoryJobQueue, clock: ManualClock) -> None:
    queue.enqueue("q", "x")
    queue.nack(_reserve(queue), delay_s=10)
    assert queue.reserve("q") is None
    clock.advance(10)
    assert _reserve(queue).attempt == 2


def test_lease_times_follow_the_clock(queue: InMemoryJobQueue, clock: ManualClock) -> None:
    queue.enqueue("q", "x")
    lease = _reserve(queue, visibility_timeout_s=30)
    assert lease.expires_at == clock() + timedelta(seconds=30)
    clock.advance(10)
    assert queue.extend(lease, 60).expires_at == clock() + timedelta(seconds=60)


def test_clock_in_another_timezone_is_normalized() -> None:
    local = timezone(timedelta(hours=-6))
    queue = InMemoryJobQueue(clock=lambda: datetime(2026, 1, 1, 6, tzinfo=local))
    queue.enqueue("q", "x")
    assert _reserve(queue, visibility_timeout_s=1).expires_at == datetime(
        2026, 1, 1, 12, 0, 1, tzinfo=UTC
    )


def test_default_clock_is_utc_now() -> None:
    queue = InMemoryJobQueue()
    queue.enqueue("q", "x")
    before = datetime.now(UTC)
    lease = _reserve(queue, visibility_timeout_s=60)
    assert (
        before + timedelta(seconds=59)
        <= lease.expires_at
        <= datetime.now(UTC) + timedelta(seconds=60)
    )


def test_each_delivery_gets_its_own_payload(queue: InMemoryJobQueue) -> None:
    payload = {"items": [1]}
    queue.enqueue("q", payload)
    payload["items"].append(2)  # the queue stored a copy
    first = _reserve(queue)
    assert first.payload == {"items": [1]}
    queue.nack(first)
    assert _reserve(queue).payload == {"items": [1]}


def test_stale_leases_are_rejected(queue: InMemoryJobQueue) -> None:
    queue.enqueue("q", "x")
    lease = _reserve(queue)
    queue.ack(lease)
    with pytest.raises(LeaseExpiredError, match="no longer held"):
        queue.ack(lease)
    forged = lease.model_copy(update={"job_id": "job-unknown"})
    with pytest.raises(LeaseExpiredError):
        queue.ack(forged)
    queue.enqueue("q", "y", job_id="job-2")
    held = _reserve(queue)
    with pytest.raises(LeaseExpiredError):
        queue.ack(held.model_copy(update={"token": "guessed"}))
    queue.ack(held)


def test_reserve_waits_for_a_job(queue: InMemoryJobQueue) -> None:
    def producer() -> None:
        time.sleep(0.1)
        queue.enqueue("q", "arrived")

    thread = threading.Thread(target=producer)
    thread.start()
    lease = queue.reserve("q", wait_s=5)
    thread.join()
    assert lease is not None
    assert lease.payload == "arrived"


def test_reserve_gives_up_after_waiting(queue: InMemoryJobQueue) -> None:
    start = time.monotonic()
    assert queue.reserve("q", wait_s=0.15) is None
    assert 0.1 <= time.monotonic() - start < 2


def test_concurrent_consumers_never_share_a_job(queue: InMemoryJobQueue) -> None:
    for n in range(200):
        queue.enqueue("q", n)
    taken: list[int] = []
    lock = threading.Lock()

    def consume() -> None:
        while (lease := queue.reserve("q")) is not None:
            assert isinstance(lease.payload, int)
            with lock:
                taken.append(lease.payload)
            queue.ack(lease)

    threads = [threading.Thread(target=consume) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(taken) == list(range(200))


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (lambda q: q.enqueue("", "x"), "queue name"),
        (lambda q: q.enqueue("q", "x", delay_s=-1), "delay_s"),
        (lambda q: q.enqueue("q", {1, 2}), "not JSON"),
        (lambda q: q.enqueue("q", float("nan")), "not JSON"),
        (lambda q: q.reserve("q", visibility_timeout_s=0), "visibility_timeout_s"),
    ],
)
def test_invalid_arguments(
    queue: InMemoryJobQueue, call: Callable[[InMemoryJobQueue], object], message: str
) -> None:
    with pytest.raises(QueueError, match=message):
        call(queue)


def test_invalid_lease_arguments(queue: InMemoryJobQueue) -> None:
    queue.enqueue("q", "x")
    lease = _reserve(queue)
    with pytest.raises(QueueError, match="seconds"):
        queue.extend(lease, 0)
    with pytest.raises(QueueError, match="delay_s"):
        queue.nack(lease, delay_s=-1)
    queue.ack(lease)


def test_manual_clock_only_moves_forward() -> None:
    clock = ManualClock(datetime(2026, 5, 1, tzinfo=timezone(timedelta(hours=2))))
    assert clock() == datetime(2026, 4, 30, 22, tzinfo=UTC)
    clock.advance(1.5)
    assert clock() == datetime(2026, 4, 30, 22, 0, 1, 500000, tzinfo=UTC)
    with pytest.raises(ValueError, match="backwards"):
        clock.advance(-1)
