"""Reusable contract tests for infrastructure implementations.

A package that implements an interface (for example an S3 ``ObjectStore``) proves it
behaves like the local one by subclassing the contract in a pytest module::

    import pytest
    from agenttrust_core.testing.contracts import ObjectStoreContract

    class TestS3ObjectStore(ObjectStoreContract):
        @pytest.fixture
        def store(self, bucket: str) -> ObjectStore:
            return S3ObjectStore(bucket, prefix=f"test-{uuid4()}/")

Every ``test_*`` method of the contract then runs against the implementation. Each
contract documents the fixtures it needs:

- ``ObjectStoreContract``: ``store``, an empty store.
- ``JobQueueContract``: ``queue``, an empty queue, and ``advance``, a function that
  moves the queue's time forward by some seconds (by default it sleeps).
- ``SecretStoreContract``: ``secret_store``, holding ``CONTRACT_SECRET_NAME`` with
  ``CONTRACT_SECRET_VALUE`` and nothing named ``CONTRACT_MISSING_SECRET``.
- ``TraceSourceContract``: ``trace_source``, serving exactly the traces of
  ``CONTRACT_OTLP_DOCUMENTS``.
- ``ResultStoreContract``: ``result_store``, an empty result store. It covers run
  tags, experiments, gate decisions and gate overrides.
"""

from __future__ import annotations

import hashlib
import io
import time
from collections.abc import Callable
from datetime import UTC, datetime

import pytest
from pydantic import JsonValue

from agenttrust_core.errors import (
    BenchmarkResultAlreadyExistsError,
    BenchmarkResultNotFoundError,
    ExperimentAlreadyExistsError,
    ExperimentNotFoundError,
    GateDecisionAlreadyExistsError,
    GateDecisionNotFoundError,
    GateOverrideAlreadyExistsError,
    GateOverrideNotFoundError,
    InvalidObjectKeyError,
    JudgeCalibrationAlreadyExistsError,
    JudgeCalibrationNotFoundError,
    LeaseExpiredError,
    ObjectExistsError,
    ObjectNotFoundError,
    RunNotFoundError,
    SecretNotFoundError,
    TagNotFoundError,
)
from agenttrust_core.models.domain import (
    AgentVersion,
    Alignment,
    BenchmarkResult,
    CachedJudgment,
    CodeCoverage,
    Comparison,
    Experiment,
    FalsePositives,
    GateDecision,
    GateOverride,
    JudgeCalibrationRecord,
    JudgeCriterionResult,
    ModelRef,
    Proportion,
    Recall,
    Run,
    RunEnv,
    RunManifest,
    StatMethod,
)
from agenttrust_core.models.enums import GateResult, RunStatus, RunTrigger, SandboxProfile
from agenttrust_core.models.ids import new_id
from agenttrust_core.providers.base import (
    MAX_OBJECT_KEY_LENGTH,
    MAX_OBJECT_KEY_SEGMENT_LENGTH,
    JobQueue,
    ObjectStore,
    SecretStore,
    TraceSource,
)
from agenttrust_core.store.base import ResultStore
from agenttrust_core.taxonomy import TAXONOMY

__all__ = [
    "CONTRACT_MISSING_SECRET",
    "CONTRACT_OTLP_DOCUMENTS",
    "CONTRACT_SECRET_NAME",
    "CONTRACT_SECRET_VALUE",
    "CONTRACT_TRACE_IDS",
    "INVALID_OBJECT_KEYS",
    "JobQueueContract",
    "ObjectStoreContract",
    "ResultStoreContract",
    "SecretStoreContract",
    "TraceSourceContract",
]

INVALID_OBJECT_KEYS: tuple[str, ...] = (
    "",
    "/absolute",
    "a/../b",
    "..",
    ".",
    "./a",
    "a/.",
    "a//b",
    "trailing/",
    "nul\x00byte",
    "with space",
    "back\\slash",
    "accented-\u00e9",
    "colon:name",
    "x" * (MAX_OBJECT_KEY_SEGMENT_LENGTH + 1),
    "/".join(["x" * 200] * 6),
)
"""Keys every ``ObjectStore`` must reject with ``InvalidObjectKeyError``."""


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class ObjectStoreContract:
    """Behavior every ``ObjectStore`` implementation must have."""

    @pytest.fixture
    def store(self) -> ObjectStore:
        """Return an empty store; implementations override this fixture."""
        raise NotImplementedError("override the 'store' fixture to return an empty store")

    # ------------------------------------------------------------------ basics

    def test_implements_the_protocol(self, store: ObjectStore) -> None:
        assert isinstance(store, ObjectStore)

    def test_put_then_get_returns_the_same_bytes(self, store: ObjectStore) -> None:
        data = bytes(range(256)) * 4
        info = store.put("runs/run_1/trials/t1.json", data)
        assert store.get("runs/run_1/trials/t1.json") == data
        assert info.key == "runs/run_1/trials/t1.json"
        assert info.size == len(data)
        assert info.sha256 in {None, _sha256(data)}

    def test_put_reports_content_type_and_metadata(self, store: ObjectStore) -> None:
        info = store.put(
            "report.json", b"{}", content_type="application/json", metadata={"run": "r1"}
        )
        assert info.content_type == "application/json"
        assert dict(info.metadata) == {"run": "r1"}
        assert info.modified_at.utcoffset() is not None

    def test_put_accepts_a_binary_stream(self, store: ObjectStore) -> None:
        data = b"line\n" * 300_000  # larger than one read chunk
        info = store.put("traces/big.jsonl", io.BytesIO(data))
        assert info.size == len(data)
        assert store.get("traces/big.jsonl") == data

    def test_empty_object(self, store: ObjectStore) -> None:
        assert store.put("empty", b"").size == 0
        assert store.get("empty") == b""
        assert store.exists("empty")

    def test_put_replaces_an_existing_object(self, store: ObjectStore) -> None:
        store.put("manifest.json", b"old content")
        store.put("manifest.json", b"new")
        assert store.get("manifest.json") == b"new"

    def test_open_streams_the_content(self, store: ObjectStore) -> None:
        store.put("a/b.txt", b"streamed")
        with store.open("a/b.txt") as stream:
            assert stream.read() == b"streamed"

    # ------------------------------------------------------------------ if_absent

    def test_put_if_absent_creates_a_new_object(self, store: ObjectStore) -> None:
        store.put("trials/t1.json", b"first", if_absent=True)
        assert store.get("trials/t1.json") == b"first"

    def test_put_if_absent_on_an_existing_key_fails(self, store: ObjectStore) -> None:
        store.put("trials/t1.json", b"first")
        with pytest.raises(ObjectExistsError):
            store.put("trials/t1.json", b"second", if_absent=True)
        assert store.get("trials/t1.json") == b"first"

    # ------------------------------------------------------------------ missing objects

    def test_get_missing_object(self, store: ObjectStore) -> None:
        with pytest.raises(ObjectNotFoundError):
            store.get("missing.json")

    def test_open_missing_object(self, store: ObjectStore) -> None:
        with pytest.raises(ObjectNotFoundError):
            store.open("missing.json")

    def test_a_prefix_is_not_an_object(self, store: ObjectStore) -> None:
        store.put("runs/run_1/manifest.json", b"{}")
        assert not store.exists("runs/run_1")
        with pytest.raises(ObjectNotFoundError):
            store.get("runs/run_1")

    def test_exists(self, store: ObjectStore) -> None:
        assert not store.exists("k")
        store.put("k", b"v")
        assert store.exists("k")

    def test_delete_is_idempotent(self, store: ObjectStore) -> None:
        store.put("k", b"v")
        store.delete("k")
        assert not store.exists("k")
        store.delete("k")
        store.delete("never/stored")

    # ------------------------------------------------------------------ listing

    def test_list_is_sorted_by_key(self, store: ObjectStore) -> None:
        # No two keys differ only in case: they may collide on case-insensitive filesystems.
        keys = ["b", "a/z", "a/b/c", "a-b", "a.b", "Z", "a/b/a", "_x", "0"]
        for key in keys:
            store.put(key, key.encode())
        listed = [info.key for info in store.list()]
        assert listed == sorted(keys)
        assert {info.key: info.size for info in store.list()} == {k: len(k) for k in keys}

    def test_list_filters_by_string_prefix(self, store: ObjectStore) -> None:
        for key in ["runs/run_1/a", "runs/run_10/a", "runs/run_2/a", "tags/latest.json"]:
            store.put(key, b"x")
        assert [i.key for i in store.list("runs/")] == [
            "runs/run_1/a",
            "runs/run_10/a",
            "runs/run_2/a",
        ]
        assert [i.key for i in store.list("runs/run_1")] == ["runs/run_1/a", "runs/run_10/a"]
        assert [i.key for i in store.list("runs/run_1/")] == ["runs/run_1/a"]
        assert [i.key for i in store.list("tags/latest.json")] == ["tags/latest.json"]
        assert list(store.list("nothing/")) == []

    def test_list_of_an_empty_store(self, store: ObjectStore) -> None:
        assert list(store.list()) == []

    def test_deleted_objects_are_not_listed(self, store: ObjectStore) -> None:
        store.put("a/1", b"x")
        store.put("a/2", b"x")
        store.delete("a/1")
        assert [i.key for i in store.list("a/")] == ["a/2"]

    # ------------------------------------------------------------------ keys and uris

    @pytest.mark.parametrize("key", INVALID_OBJECT_KEYS)
    def test_invalid_keys_are_rejected(self, store: ObjectStore, key: str) -> None:
        with pytest.raises(InvalidObjectKeyError):
            store.put(key, b"x")
        with pytest.raises(InvalidObjectKeyError):
            store.get(key)
        with pytest.raises(InvalidObjectKeyError):
            store.open(key)
        with pytest.raises(InvalidObjectKeyError):
            store.exists(key)
        with pytest.raises(InvalidObjectKeyError):
            store.delete(key)
        with pytest.raises(InvalidObjectKeyError):
            store.uri(key)

    def test_longest_valid_key(self, store: ObjectStore) -> None:
        key = "/".join(["k" * 200] * 5)
        key += "k" * (MAX_OBJECT_KEY_LENGTH - len(key))
        assert len(key) == MAX_OBJECT_KEY_LENGTH
        store.put(key, b"x")
        assert store.get(key) == b"x"
        assert [info.key for info in store.list()] == [key]

    def test_longest_valid_segment(self, store: ObjectStore) -> None:
        key = "a/" + "k" * MAX_OBJECT_KEY_SEGMENT_LENGTH
        store.put(key, b"x")
        assert store.get(key) == b"x"

    @pytest.mark.parametrize("prefix", ["/abs", "a/../", "a//", "nul\x00"])
    def test_invalid_list_prefix_is_rejected(self, store: ObjectStore, prefix: str) -> None:
        with pytest.raises(InvalidObjectKeyError):
            list(store.list(prefix))

    def test_uri_is_absolute_and_stable(self, store: ObjectStore) -> None:
        uri = store.uri("runs/run_1/manifest.json")
        assert "://" in uri
        assert uri.endswith("runs/run_1/manifest.json")
        assert store.uri("runs/run_1/manifest.json") == uri


# --------------------------------------------------------------------------- job queue

QUEUE = "contract-jobs"


class JobQueueContract:
    """Behavior every ``JobQueue`` implementation must have."""

    @pytest.fixture
    def queue(self) -> JobQueue:
        """Return an empty queue; implementations override this fixture."""
        raise NotImplementedError("override the 'queue' fixture to return an empty queue")

    @pytest.fixture
    def advance(self) -> Callable[[float], None]:
        """Move the queue's time forward; override it when the queue takes a clock."""
        return time.sleep  # pragma: no cover - used by queues without an injectable clock

    def test_implements_the_protocol(self, queue: JobQueue) -> None:
        assert isinstance(queue, JobQueue)

    def test_enqueue_then_reserve(self, queue: JobQueue) -> None:
        payload: JsonValue = {"case": "refund", "n": [1, 2.5, None, True], "text": "caf\u00e9"}
        job_id = queue.enqueue(QUEUE, payload)
        lease = queue.reserve(QUEUE)
        assert lease is not None
        assert (lease.job_id, lease.queue, lease.payload, lease.attempt) == (
            job_id,
            QUEUE,
            payload,
            1,
        )
        assert lease.expires_at > datetime(2000, 1, 1, tzinfo=UTC)

    def test_reserve_on_an_empty_queue(self, queue: JobQueue) -> None:
        assert queue.reserve(QUEUE) is None

    def test_a_leased_job_is_not_delivered_twice(self, queue: JobQueue) -> None:
        queue.enqueue(QUEUE, "x")
        assert queue.reserve(QUEUE) is not None
        assert queue.reserve(QUEUE) is None

    def test_queues_are_independent(self, queue: JobQueue) -> None:
        queue.enqueue(QUEUE, "x")
        assert queue.reserve(QUEUE + "-other") is None

    def test_enqueue_is_idempotent_by_job_id(self, queue: JobQueue) -> None:
        assert queue.enqueue(QUEUE, "first", job_id="job-1") == "job-1"
        assert queue.enqueue(QUEUE, "second", job_id="job-1") == "job-1"
        lease = queue.reserve(QUEUE)
        assert lease is not None
        assert lease.payload == "first"
        assert queue.reserve(QUEUE) is None

    def test_acked_job_is_gone(self, queue: JobQueue, advance: Callable[[float], None]) -> None:
        queue.enqueue(QUEUE, "x")
        lease = queue.reserve(QUEUE, visibility_timeout_s=1)
        assert lease is not None
        queue.ack(lease)
        advance(1.5)
        assert queue.reserve(QUEUE) is None

    def test_expired_lease_returns_the_job_with_the_next_attempt(
        self, queue: JobQueue, advance: Callable[[float], None]
    ) -> None:
        queue.enqueue(QUEUE, "x")
        first = queue.reserve(QUEUE, visibility_timeout_s=1)
        assert first is not None
        advance(1.5)
        second = queue.reserve(QUEUE, visibility_timeout_s=30)
        assert second is not None
        assert (second.job_id, second.attempt) == (first.job_id, 2)
        with pytest.raises(LeaseExpiredError):
            queue.ack(first)
        queue.ack(second)

    def test_expired_lease_cannot_be_extended_or_nacked(
        self, queue: JobQueue, advance: Callable[[float], None]
    ) -> None:
        queue.enqueue(QUEUE, "x")
        lease = queue.reserve(QUEUE, visibility_timeout_s=1)
        assert lease is not None
        advance(1.5)
        with pytest.raises(LeaseExpiredError):
            queue.extend(lease, 30)
        with pytest.raises(LeaseExpiredError):
            queue.nack(lease)

    def test_nack_requeues_or_drops(self, queue: JobQueue) -> None:
        queue.enqueue(QUEUE, "x")
        first = queue.reserve(QUEUE)
        assert first is not None
        queue.nack(first)
        second = queue.reserve(QUEUE)
        assert second is not None
        assert second.attempt == 2
        queue.nack(second, requeue=False)
        assert queue.reserve(QUEUE) is None

    def test_delayed_job_waits(self, queue: JobQueue, advance: Callable[[float], None]) -> None:
        queue.enqueue(QUEUE, "later", delay_s=2)
        assert queue.reserve(QUEUE) is None
        advance(2.5)
        lease = queue.reserve(QUEUE)
        assert lease is not None
        assert lease.payload == "later"

    def test_extend_keeps_the_lease(
        self, queue: JobQueue, advance: Callable[[float], None]
    ) -> None:
        queue.enqueue(QUEUE, "x")
        lease = queue.reserve(QUEUE, visibility_timeout_s=1)
        assert lease is not None
        extended = queue.extend(lease, 30)
        assert extended.expires_at > lease.expires_at
        advance(1.5)
        assert queue.reserve(QUEUE) is None
        queue.ack(extended)


# --------------------------------------------------------------------------- secrets

CONTRACT_SECRET_NAME = "AGENTTRUST_CONTRACT_SECRET"
CONTRACT_SECRET_VALUE = "contract-secret-value-7d3f9a"
CONTRACT_MISSING_SECRET = "AGENTTRUST_CONTRACT_MISSING_SECRET"


class SecretStoreContract:
    """Behavior every ``SecretStore`` implementation must have."""

    @pytest.fixture
    def secret_store(self) -> SecretStore:
        """Return a store holding ``CONTRACT_SECRET_NAME``; implementations override it."""
        raise NotImplementedError("override the 'secret_store' fixture")

    def test_implements_the_protocol(self, secret_store: SecretStore) -> None:
        assert isinstance(secret_store, SecretStore)

    def test_get_returns_a_hidden_value(self, secret_store: SecretStore) -> None:
        secret = secret_store.get(CONTRACT_SECRET_NAME)
        assert secret.get_secret_value() == CONTRACT_SECRET_VALUE
        assert CONTRACT_SECRET_VALUE not in f"{secret} {secret!r} {secret_store!r}"

    def test_has(self, secret_store: SecretStore) -> None:
        assert secret_store.has(CONTRACT_SECRET_NAME)
        assert not secret_store.has(CONTRACT_MISSING_SECRET)
        assert not secret_store.has("")

    def test_missing_secret_is_named_without_values(self, secret_store: SecretStore) -> None:
        with pytest.raises(SecretNotFoundError) as caught:
            secret_store.get(CONTRACT_MISSING_SECRET)
        assert CONTRACT_MISSING_SECRET in str(caught.value)
        assert CONTRACT_SECRET_VALUE not in str(caught.value)
        with pytest.raises(SecretNotFoundError):
            secret_store.get("")


# --------------------------------------------------------------------------- traces

_HOUR_NS = 3600 * 10**9
_BASE_NS = int(datetime(2026, 1, 1, tzinfo=UTC).timestamp()) * 10**9

CONTRACT_TRACE_IDS = (
    "0af7651916cd43dd8448eb211c80319c",
    "4bf92f3577b34da6a3ce929d0e0e4736",
    "c0ffee00c0ffee00c0ffee00c0ffee00",
)


def _otlp_document(trace_id: str, start_ns: int) -> dict[str, JsonValue]:
    names = ["agent.run", "llm.call", "tool.call"]
    spans: list[JsonValue] = [
        {
            "traceId": trace_id,
            "spanId": f"{index + 1:016x}",
            "name": name,
            "startTimeUnixNano": str(start_ns + index * 10**6),
            "endTimeUnixNano": str(start_ns + (index + 1) * 10**6),
        }
        for index, name in enumerate(names)
    ]
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "contract-agent"}}
                    ]
                },
                "scopeSpans": [{"scope": {"name": "agenttrust"}, "spans": spans}],
            }
        ]
    }


CONTRACT_OTLP_DOCUMENTS: tuple[dict[str, JsonValue], ...] = tuple(
    _otlp_document(trace_id, _BASE_NS + n * _HOUR_NS)
    for n, trace_id in enumerate(CONTRACT_TRACE_IDS)
)
"""Three traces of three spans each, one hour apart, as OTLP/JSON export requests."""


class TraceSourceContract:
    """Behavior every ``TraceSource`` implementation must have."""

    @pytest.fixture
    def trace_source(self) -> TraceSource:
        """Return a source serving ``CONTRACT_OTLP_DOCUMENTS``; implementations override it."""
        raise NotImplementedError("override the 'trace_source' fixture")

    def test_implements_the_protocol(self, trace_source: TraceSource) -> None:
        assert isinstance(trace_source, TraceSource)
        assert trace_source.id

    def test_every_trace_once_with_its_spans(self, trace_source: TraceSource) -> None:
        envelopes = list(trace_source.iter_traces())
        assert sorted(e.trace_id for e in envelopes) == sorted(CONTRACT_TRACE_IDS)
        for envelope in envelopes:
            assert envelope.source_id == trace_source.id
            assert len(envelope.spans) == 3
            for span in envelope.spans:
                assert isinstance(span, dict)
                assert span["traceId"] == envelope.trace_id

    def test_limit(self, trace_source: TraceSource) -> None:
        assert len(list(trace_source.iter_traces(limit=2))) == 2
        assert list(trace_source.iter_traces(limit=0)) == []

    def test_time_window_is_half_open(self, trace_source: TraceSource) -> None:
        envelopes = list(trace_source.iter_traces())
        pivot = sorted(e.received_at for e in envelopes)[1]
        later = {e.trace_id for e in trace_source.iter_traces(since=pivot)}
        earlier = {e.trace_id for e in trace_source.iter_traces(until=pivot)}
        assert later == {e.trace_id for e in envelopes if e.received_at >= pivot}
        assert earlier == {e.trace_id for e in envelopes if e.received_at < pivot}
        assert later.isdisjoint(earlier)
        assert later | earlier == set(CONTRACT_TRACE_IDS)
        assert list(trace_source.iter_traces(since=pivot, until=pivot)) == []


# --------------------------------------------------------------------------- result store

_CONTRACT_STARTED = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def _contract_run() -> RunManifest:
    agent = AgentVersion(
        id="agv_" + "c" * 16,
        agent_id="contract-agent",
        config_hash="sha256:" + "c" * 64,
        model=ModelRef(provider="contract", name="contract-model"),
        created_at=_CONTRACT_STARTED,
    )
    run = Run(
        id=new_id("run"),
        project="contract",
        agent_version_id=agent.id,
        sandbox_profile=SandboxProfile.STANDARD,
        seed=1,
        status=RunStatus.COMPLETED,
        trigger=RunTrigger.LOCAL,
        started_at=_CONTRACT_STARTED,
        env=RunEnv(core_version="0.0.0", python="3.12.0", platform="contract"),
    )
    return RunManifest(run=run, agent_version=agent)


def _contract_experiment() -> Experiment:
    baseline, candidate = new_id("run"), new_id("run")
    return Experiment(
        id=new_id("exp"),
        created_at=_CONTRACT_STARTED,
        run_ids=(baseline, candidate),
        baseline_run_id=baseline,
        baseline_mode="stored",
        confidence=0.95,
        method=StatMethod(resamples=1, permutations=1, seed=1),
        comparisons=(
            Comparison(
                candidate_run_id=candidate,
                seed=1,
                alignment=Alignment(paired_cases=(), baseline_only=(), candidate_only=()),
            ),
        ),
    )


class ResultStoreContract:
    """Run tags, experiments and gate decisions, as every ``ResultStore`` keeps them."""

    @pytest.fixture
    def result_store(self) -> ResultStore:
        """Return an empty result store; implementations override this fixture."""
        raise NotImplementedError("override the 'result_store' fixture to return an empty store")

    def _stored_run(self, result_store: ResultStore) -> str:
        manifest = _contract_run()
        result_store.create_run(manifest)
        return manifest.run.id

    # ------------------------------------------------------------------ tags

    def test_a_tag_resolves_to_its_run_and_moving_it_replaces_the_run(
        self, result_store: ResultStore
    ) -> None:
        first, second = self._stored_run(result_store), self._stored_run(result_store)
        result_store.set_tag("prod-current", first)
        assert result_store.resolve_tag("prod-current") == first
        result_store.set_tag("prod-current", second)
        assert result_store.resolve_tag("prod-current") == second

    def test_tags_are_listed_by_name(self, result_store: ResultStore) -> None:
        run_id = self._stored_run(result_store)
        assert result_store.list_tags() == []
        for name in ("staging", "prod-current", "canary"):
            result_store.set_tag(name, run_id)
        assert result_store.list_tags() == [
            ("canary", run_id),
            ("prod-current", run_id),
            ("staging", run_id),
        ]

    def test_a_missing_tag_and_a_missing_run_are_errors(self, result_store: ResultStore) -> None:
        with pytest.raises(TagNotFoundError):
            result_store.resolve_tag("prod-current")
        with pytest.raises(RunNotFoundError):
            result_store.set_tag("prod-current", new_id("run"))
        with pytest.raises(TagNotFoundError):
            result_store.resolve_tag("prod-current")

    # ------------------------------------------------------------------ experiments

    def test_an_experiment_reads_back_unchanged(self, result_store: ResultStore) -> None:
        experiment = _contract_experiment()
        result_store.write_experiment(experiment)
        assert result_store.get_experiment(experiment.id) == experiment

    def test_an_experiment_is_written_once(self, result_store: ResultStore) -> None:
        experiment = _contract_experiment()
        result_store.write_experiment(experiment)
        changed = experiment.model_copy(update={"confidence": 0.9})
        with pytest.raises(ExperimentAlreadyExistsError):
            result_store.write_experiment(changed)
        assert result_store.get_experiment(experiment.id) == experiment

    def test_a_missing_experiment_is_an_error(self, result_store: ResultStore) -> None:
        with pytest.raises(ExperimentNotFoundError):
            result_store.get_experiment(new_id("exp"))

    def test_experiments_are_listed_newest_first_up_to_the_limit(
        self, result_store: ResultStore
    ) -> None:
        assert result_store.list_experiments() == []
        stored = [_contract_experiment() for _ in range(3)]
        for experiment in stored:
            result_store.write_experiment(experiment)
        newest_first = [experiment.id for experiment in reversed(stored)]
        assert [item.id for item in result_store.list_experiments()] == newest_first
        assert [item.id for item in result_store.list_experiments(limit=2)] == newest_first[:2]

    # ------------------------------------------------------------------ gate decisions

    def test_a_gate_decision_reads_back_unchanged(self, result_store: ResultStore) -> None:
        decision = _contract_decision()
        result_store.write_gate_decision(decision)
        assert result_store.get_gate_decision(decision.id) == decision

    def test_a_gate_decision_is_written_once(self, result_store: ResultStore) -> None:
        decision = _contract_decision()
        result_store.write_gate_decision(decision)
        changed = decision.model_copy(update={"blocked": True})
        with pytest.raises(GateDecisionAlreadyExistsError):
            result_store.write_gate_decision(changed)
        assert result_store.get_gate_decision(decision.id) == decision

    def test_a_missing_gate_decision_is_an_error(self, result_store: ResultStore) -> None:
        with pytest.raises(GateDecisionNotFoundError):
            result_store.get_gate_decision(new_id("gdc"))

    def test_gate_decisions_are_listed_newest_first_up_to_the_limit(
        self, result_store: ResultStore
    ) -> None:
        assert result_store.list_gate_decisions() == []
        stored = [_contract_decision() for _ in range(3)]
        for decision in stored:
            result_store.write_gate_decision(decision)
        newest_first = [decision.id for decision in reversed(stored)]
        assert [item.id for item in result_store.list_gate_decisions()] == newest_first
        assert [item.id for item in result_store.list_gate_decisions(limit=2)] == newest_first[:2]

    # ------------------------------------------------------------------ gate overrides

    def test_an_override_reads_back_and_leaves_the_decision_unchanged(
        self, result_store: ResultStore
    ) -> None:
        decision = _contract_decision()
        result_store.write_gate_decision(decision)
        override = _contract_override(decision.id)
        result_store.write_gate_override(override)
        assert result_store.get_gate_override(override.id) == override
        assert result_store.get_gate_decision(decision.id) == decision

    def test_an_override_is_written_once(self, result_store: ResultStore) -> None:
        decision = _contract_decision()
        result_store.write_gate_decision(decision)
        override = _contract_override(decision.id)
        result_store.write_gate_override(override)
        changed = override.model_copy(update={"approver": "grace"})
        with pytest.raises(GateOverrideAlreadyExistsError):
            result_store.write_gate_override(changed)
        assert result_store.get_gate_override(override.id) == override
        assert result_store.get_gate_decision(decision.id) == decision

    def test_an_override_requires_the_decision(self, result_store: ResultStore) -> None:
        with pytest.raises(GateDecisionNotFoundError):
            result_store.write_gate_override(_contract_override(new_id("gdc")))

    def test_a_missing_gate_override_is_an_error(self, result_store: ResultStore) -> None:
        with pytest.raises(GateOverrideNotFoundError):
            result_store.get_gate_override(new_id("ovr"))

    def test_gate_overrides_are_listed_newest_first_up_to_the_limit(
        self, result_store: ResultStore
    ) -> None:
        decision = _contract_decision()
        result_store.write_gate_decision(decision)
        assert result_store.list_gate_overrides() == []
        stored = [_contract_override(decision.id) for _ in range(3)]
        for override in stored:
            result_store.write_gate_override(override)
        newest_first = [override.id for override in reversed(stored)]
        assert [item.id for item in result_store.list_gate_overrides()] == newest_first
        assert [item.id for item in result_store.list_gate_overrides(limit=2)] == newest_first[:2]

    # ------------------------------------------------------------------ judge calibration

    def test_a_calibration_reads_back_unchanged(self, result_store: ResultStore) -> None:
        record = _contract_calibration()
        result_store.write_judge_calibration(record)
        assert result_store.get_judge_calibration(record.id) == record

    def test_a_calibration_is_written_once(self, result_store: ResultStore) -> None:
        record = _contract_calibration()
        result_store.write_judge_calibration(record)
        changed = record.model_copy(update={"kappa": 0.9})
        with pytest.raises(JudgeCalibrationAlreadyExistsError):
            result_store.write_judge_calibration(changed)
        assert result_store.get_judge_calibration(record.id) == record

    def test_a_missing_calibration_is_an_error(self, result_store: ResultStore) -> None:
        with pytest.raises(JudgeCalibrationNotFoundError):
            result_store.get_judge_calibration(new_id("cal"))

    def test_calibrations_are_listed_newest_first_up_to_the_limit(
        self, result_store: ResultStore
    ) -> None:
        assert result_store.list_judge_calibrations() == []
        stored = [_contract_calibration() for _ in range(3)]
        for record in stored:
            result_store.write_judge_calibration(record)
        newest_first = [record.id for record in reversed(stored)]
        assert [item.id for item in result_store.list_judge_calibrations()] == newest_first
        limited = result_store.list_judge_calibrations(limit=2)
        assert [item.id for item in limited] == newest_first[:2]

    # ------------------------------------------------------------------ judge cache

    def test_a_cached_judgment_reads_back_and_is_kept_once(self, result_store: ResultStore) -> None:
        key = hashlib.sha256(b"judgment").hexdigest()
        assert result_store.get_cached_judgment(key) is None
        first = CachedJudgment(
            model="judge-0001",
            criteria=(JudgeCriterionResult(id="states-amount", met=True, rationale="ok"),),
        )
        result_store.put_cached_judgment(key, first)
        result_store.put_cached_judgment(key, first.model_copy(update={"model": "other"}))
        assert result_store.get_cached_judgment(key) == first

    def test_a_judge_cache_key_must_be_a_sha256_hex_digest(self, result_store: ResultStore) -> None:
        with pytest.raises(InvalidObjectKeyError):
            result_store.get_cached_judgment("../runs/x")

    # ------------------------------------------------------------------ benchmark results

    def test_a_benchmark_result_reads_back_unchanged(self, result_store: ResultStore) -> None:
        result = _contract_benchmark_result()
        result_store.write_benchmark_result(result)
        assert result_store.get_benchmark_result(result.id) == result

    def test_a_benchmark_result_is_written_once(self, result_store: ResultStore) -> None:
        result = _contract_benchmark_result()
        result_store.write_benchmark_result(result)
        changed = result.model_copy(update={"seed": 2})
        with pytest.raises(BenchmarkResultAlreadyExistsError):
            result_store.write_benchmark_result(changed)
        assert result_store.get_benchmark_result(result.id) == result

    def test_a_missing_benchmark_result_is_an_error(self, result_store: ResultStore) -> None:
        with pytest.raises(BenchmarkResultNotFoundError):
            result_store.get_benchmark_result(new_id("ben"))


def _contract_benchmark_result() -> BenchmarkResult:
    return BenchmarkResult(
        id=new_id("ben"),
        benchmark="zoo-dev",
        platform_version="0.0.0",
        spec_hash="sha256:" + "ab" * 32,
        seed=1,
        started_at=_CONTRACT_STARTED,
        finished_at=_CONTRACT_STARTED,
        recall=Recall(overall=Proportion(n=0)),
        false_positives=FalsePositives(rate=Proportion(n=0)),
        coverage=tuple(
            CodeCoverage(code=code, category=failure.category, status="not_measured")
            for code, failure in TAXONOMY.items()
        ),
    )


def _contract_calibration() -> JudgeCalibrationRecord:
    return JudgeCalibrationRecord(
        id=new_id("cal"),
        rubric="rubrics/refund_quality.yaml",
        judge="haiku",
        state="calibrated",
        kappa=0.8,
        ci_low=0.7,
        ci_high=0.9,
        created_at=_CONTRACT_STARTED,
    )


def _contract_override(decision_id: str) -> GateOverride:
    return GateOverride(
        id=new_id("ovr"),
        decision_id=decision_id,
        justification="accepted for this release window",
        approver="ada",
        expires_at=datetime(2026, 2, 1, tzinfo=UTC),
        created_at=_CONTRACT_STARTED,
    )


def _contract_decision() -> GateDecision:
    return GateDecision(
        id=new_id("gdc"),
        gate_id="production",
        gate_version="sha256:" + "a" * 64,
        run_id=new_id("run"),
        result=GateResult.PASS,
        blocked=False,
        decision_mode="interval",
        confidence=0.95,
        inputs_digest="sha256:" + "b" * 64,
        created_at=_CONTRACT_STARTED,
    )
