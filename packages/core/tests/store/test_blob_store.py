"""``BlobResultStore`` on the local object store: runs, trials, traces and artifacts."""

from __future__ import annotations

import io
import json
import logging
import os
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from project_files import MANIFEST, SUITE
from pydantic import ValidationError
from store_records import AGENT_HASH, OTHER_AGENT_HASH, STARTED, later, make_manifest, make_trial

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.errors import (
    BenchmarkResultAlreadyExistsError,
    BenchmarkResultNotFoundError,
    ConfigError,
    CorruptRecordError,
    ExperimentAlreadyExistsError,
    ExperimentNotFoundError,
    GateDecisionAlreadyExistsError,
    GateDecisionNotFoundError,
    GateOverrideAlreadyExistsError,
    GateOverrideNotFoundError,
    InvalidObjectKeyError,
    JudgeCalibrationAlreadyExistsError,
    JudgeCalibrationNotFoundError,
    ObjectNotFoundError,
    RunAlreadyExistsError,
    RunNotFoundError,
    TagNotFoundError,
    TrialAlreadyExistsError,
)
from agenttrust_core.models.domain import (
    Alignment,
    BenchmarkResult,
    CodeCoverage,
    Comparison,
    CostSummary,
    Experiment,
    FalsePositives,
    GateDecision,
    GateOverride,
    JudgeCalibrationRecord,
    Proportion,
    Recall,
    RunManifest,
    StatMethod,
    TrialCounts,
)
from agenttrust_core.models.enums import GateResult, RunStatus, RunTrigger
from agenttrust_core.models.ids import new_id
from agenttrust_core.store import (
    CORRUPT,
    BlobResultStore,
    ResultStore,
    RunFilter,
    RunUpdate,
    config_snapshot,
    open_local_store,
    write_config_snapshot,
)
from agenttrust_core.taxonomy import TAXONOMY
from agenttrust_core.testing.contracts import ResultStoreContract


class TestBlobResultStoreContract(ResultStoreContract):
    @pytest.fixture
    def result_store(self, tmp_path: Path) -> ResultStore:
        return open_local_store(tmp_path, environ={})


@pytest.fixture
def store(tmp_path: Path) -> BlobResultStore:
    # The records in this file are dated around STARTED. Read them from that clock so a
    # running run is still running; a reader using the wall clock would call it interrupted.
    return open_local_store(tmp_path, environ={}, clock=lambda: later(4))


@pytest.fixture
def run(store: BlobResultStore) -> RunManifest:
    manifest = make_manifest()
    store.create_run(manifest)
    return manifest


def _store_dir(store: BlobResultStore) -> Path:
    return Path(store.objects.uri("LAYOUT").removeprefix("file://")).parent


def _files(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}


# ---------------------------------------------------------------- runs


def test_create_and_get_run(store: BlobResultStore, run: RunManifest) -> None:
    assert store.get_run(run.run.id) == run
    stored = _store_dir(store) / "runs" / run.run.id / "manifest.json"
    assert RunManifest.model_validate_json(stored.read_bytes()) == run


def test_create_run_twice_fails(store: BlobResultStore, run: RunManifest) -> None:
    with pytest.raises(RunAlreadyExistsError):
        store.create_run(run.model_copy(update={"suites": ()}))
    assert store.get_run(run.run.id) == run


def test_get_missing_run(store: BlobResultStore) -> None:
    with pytest.raises(RunNotFoundError):
        store.get_run(new_id("run"))


def test_update_run_replaces_the_given_fields(store: BlobResultStore, run: RunManifest) -> None:
    updated = store.update_run(
        run.run.id,
        RunUpdate(
            status=RunStatus.COMPLETED,
            finished_at=later(5),
            counts=TrialCounts(total=2, passed=2),
            cost=CostSummary(input_tokens=10),
        ),
    )
    assert updated.run.status is RunStatus.COMPLETED
    assert updated.run.finished_at == later(5)
    assert updated.run.counts.passed == 2
    assert updated.run.heartbeat_at is None  # not set: kept
    assert updated.run.seed == run.run.seed
    assert store.get_run(run.run.id) == updated


def test_update_run_validates_the_result(store: BlobResultStore, run: RunManifest) -> None:
    with pytest.raises(ValidationError, match="finished_at"):
        store.update_run(run.run.id, RunUpdate(finished_at=later(-60)))
    with pytest.raises(ValidationError, match="interrupted"):
        store.update_run(run.run.id, RunUpdate(status=RunStatus.INTERRUPTED))
    assert store.get_run(run.run.id) == run


def test_update_missing_run(store: BlobResultStore) -> None:
    with pytest.raises(RunNotFoundError):
        store.update_run(new_id("run"), RunUpdate(status=RunStatus.FAILED))


def _increment_total(manifest: RunManifest) -> RunUpdate:
    counts = manifest.run.counts
    return RunUpdate(counts=counts.model_copy(update={"total": counts.total + 1}))


def test_concurrent_updates_are_not_lost(store: BlobResultStore, run: RunManifest) -> None:
    threads_count, increments = 8, 25
    stop = threading.Event()
    reader_errors: list[BaseException] = []
    reads = 0

    def reader() -> None:
        nonlocal reads
        while not stop.is_set():
            try:
                store.get_run(run.run.id)  # always a complete, valid manifest
                reads += 1
            except BaseException as error:  # reported by the assertion below
                reader_errors.append(error)

    def writer() -> None:
        for _ in range(increments):
            store.update_run(run.run.id, _increment_total)

    reading = threading.Thread(target=reader)
    reading.start()
    writers = [threading.Thread(target=writer) for _ in range(threads_count)]
    for thread in writers:
        thread.start()
    for thread in writers:
        thread.join()
    stop.set()
    reading.join()
    assert reader_errors == []
    assert reads > 0
    assert store.get_run(run.run.id).run.counts.total == threads_count * increments


def test_interrupted_update_keeps_the_previous_manifest(
    store: BlobResultStore, run: RunManifest, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _store_dir(store)
    before = _files(root)

    def crash(*args: object, **kwargs: object) -> None:
        raise OSError("process killed")

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(OSError, match="process killed"):
        store.update_run(run.run.id, RunUpdate(status=RunStatus.FAILED))
    monkeypatch.undo()
    assert store.get_run(run.run.id) == run
    assert _files(root) == before
    assert list((root / "tmp").iterdir()) == []


# ---------------------------------------------------------------- listing


def test_list_runs_newest_first(store: BlobResultStore) -> None:
    ids = [make_manifest().run.id for _ in range(3)]
    for run_id in ids:
        store.create_run(make_manifest(run_id))
    listed = store.list_runs()
    assert [summary.run_id for summary in listed] == ids[::-1]
    assert listed[0].project == "demo"
    assert listed[0].agent_id == "support"
    assert listed[0].agent_config_hash == AGENT_HASH
    assert [s.run_id for s in store.list_runs(limit=2)] == ids[:0:-1]
    assert store.list_runs(limit=0) == []


def test_list_runs_applies_the_filter(store: BlobResultStore) -> None:
    old = make_manifest(started_at=later(0))
    ci = make_manifest(trigger=RunTrigger.CI, started_at=later(10))
    done = make_manifest(
        status=RunStatus.COMPLETED, started_at=later(20), agent_config_hash=OTHER_AGENT_HASH
    )
    for manifest in (old, ci, done):
        store.create_run(manifest)

    def listed(criteria: RunFilter) -> list[str]:
        return [summary.run_id for summary in store.list_runs(criteria)]

    assert listed(RunFilter(status=frozenset({RunStatus.COMPLETED}))) == [done.run.id]
    assert listed(RunFilter(trigger=frozenset({RunTrigger.CI}))) == [ci.run.id]
    assert listed(RunFilter(since=later(10))) == [done.run.id, ci.run.id]
    assert listed(RunFilter(agent_config_hash=AGENT_HASH)) == [ci.run.id, old.run.id]
    assert listed(RunFilter()) == [done.run.id, ci.run.id, old.run.id]
    assert listed(RunFilter(status=frozenset({RunStatus.RUNNING}), since=later(5))) == [ci.run.id]


def test_corrupt_manifest_listed_not_crash(
    store: BlobResultStore, run: RunManifest, caplog: pytest.LogCaptureFixture
) -> None:
    broken = make_manifest().run.id
    store.objects.put(f"runs/{broken}/manifest.json", b'{"run": {"api_key": "sk-leaked"}')
    with caplog.at_level(logging.WARNING, logger="agenttrust.store"):
        listed = store.list_runs()
    assert [(s.run_id, s.status) for s in listed] == [(broken, CORRUPT), (run.run.id, "running")]
    assert listed[0].problem is not None
    assert f"runs/{broken}/manifest.json" in listed[0].problem
    assert "sk-leaked" not in listed[0].problem
    assert listed[0].project is None
    assert broken in caplog.text
    assert [s.run_id for s in store.list_runs(RunFilter(trigger=frozenset(RunTrigger)))] == [
        run.run.id
    ]


def test_get_corrupt_run_names_the_record_without_values(store: BlobResultStore) -> None:
    run_id = make_manifest().run.id
    data = make_manifest(run_id).model_dump(mode="json")
    data["run"]["seed"] = "sk-not-a-number"
    store.objects.put(f"runs/{run_id}/manifest.json", b"not json")
    with pytest.raises(CorruptRecordError, match="not a valid RunManifest"):
        store.get_run(run_id)
    store.objects.put(f"runs/{run_id}/manifest.json", json.dumps(data).encode())
    with pytest.raises(CorruptRecordError, match=r"first at run\.seed") as caught:
        store.get_run(run_id)
    assert "sk-not-a-number" not in str(caught.value)


def test_listing_ignores_objects_that_are_not_run_manifests(
    store: BlobResultStore, run: RunManifest
) -> None:
    orphan = make_manifest().run.id
    store.objects.put(f"runs/{orphan}/trials/x.json", b"{}")  # no manifest: not a run
    store.objects.put("runs/notes.txt", b"x")
    assert [s.run_id for s in store.list_runs()] == [run.run.id]


def test_run_deleted_while_listing_is_skipped(
    store: BlobResultStore, run: RunManifest, monkeypatch: pytest.MonkeyPatch
) -> None:
    gone = make_manifest()
    store.create_run(gone)
    real_get_run = store.get_run

    def get_run(run_id: str) -> RunManifest:
        if run_id == gone.run.id:
            store.delete_run(run_id)
        return real_get_run(run_id)

    monkeypatch.setattr(store, "get_run", get_run)
    assert [s.run_id for s in store.list_runs()] == [run.run.id]


# ---------------------------------------------------------------- trials


def test_write_and_iterate_trials(store: BlobResultStore, run: RunManifest) -> None:
    records = [make_trial(run.run.id) for _ in range(3)]
    for record in reversed(records):
        store.write_trial(run.run.id, record)
    store.objects.put(f"runs/{run.run.id}/trials/README.txt", b"not a record")
    assert list(store.iter_trials(run.run.id)) == records  # trial ids sort by creation


def test_trial_immutable(store: BlobResultStore, run: RunManifest) -> None:
    record = make_trial(run.run.id)
    store.write_trial(run.run.id, record)
    with pytest.raises(TrialAlreadyExistsError):
        store.write_trial(run.run.id, record)


def test_trial_needs_its_run(store: BlobResultStore, run: RunManifest) -> None:
    missing = new_id("run")
    with pytest.raises(RunNotFoundError):
        store.write_trial(missing, make_trial(missing))
    with pytest.raises(ValueError, match="another run"):
        store.write_trial(run.run.id, make_trial(new_id("run")))
    with pytest.raises(RunNotFoundError):
        list(store.iter_trials(new_id("run")))


def test_corrupt_trial_record(store: BlobResultStore, run: RunManifest) -> None:
    trial_id = new_id("trl")
    store.objects.put(f"runs/{run.run.id}/trials/{trial_id}.json", b"[]")
    with pytest.raises(CorruptRecordError, match="not a valid TrialRecord"):
        list(store.iter_trials(run.run.id))


# ---------------------------------------------------------------- traces and artifacts


def test_trace_ref_relative_to_run(store: BlobResultStore, run: RunManifest) -> None:
    trial_id = new_id("trl")
    lines = [b'{"span": %d}\n' % n for n in range(1000)]
    ref = store.write_trace(run.run.id, trial_id, iter(lines))
    assert ref == f"traces/{trial_id}.jsonl"
    with store.open_trace(run.run.id, trial_id) as stream:
        assert stream.read() == b"".join(lines)
    assert (_store_dir(store) / "runs" / run.run.id / ref).is_file()


def test_trace_with_large_and_empty_chunks(store: BlobResultStore, run: RunManifest) -> None:
    trial_id = new_id("trl")
    big = b"x" * (3 * 1024 * 1024 + 7)

    def chunks() -> Iterator[bytes]:
        yield b""
        yield big
        yield bytearray(b"tail")  # type: ignore[misc]

    store.write_trace(run.run.id, trial_id, chunks())
    with store.open_trace(run.run.id, trial_id) as stream:
        assert stream.read() == big + b"tail"
    empty = new_id("trl")
    store.write_trace(run.run.id, empty, [])
    with store.open_trace(run.run.id, empty) as stream:
        assert stream.read() == b""


def test_trace_is_written_once(store: BlobResultStore, run: RunManifest) -> None:
    trial_id = new_id("trl")
    store.write_trace(run.run.id, trial_id, [b"first\n"])
    with pytest.raises(TrialAlreadyExistsError):
        store.write_trace(run.run.id, trial_id, [b"second\n"])
    with store.open_trace(run.run.id, trial_id) as stream:
        assert stream.read() == b"first\n"


def test_trace_needs_its_run(store: BlobResultStore, run: RunManifest) -> None:
    with pytest.raises(RunNotFoundError):
        store.write_trace(new_id("run"), new_id("trl"), [b"x"])
    with pytest.raises(RunNotFoundError):
        store.open_trace(new_id("run"), new_id("trl"))
    with pytest.raises(ObjectNotFoundError):
        store.open_trace(run.run.id, new_id("trl"))


def test_artifacts(store: BlobResultStore, run: RunManifest) -> None:
    name = store.write_artifact(run.run.id, "reports/report.html", b"<html>", "text/html")
    assert name == "reports/report.html"
    store.write_artifact(run.run.id, name, io.BytesIO(b"<html>v2"), "text/html")
    with store.open_artifact(run.run.id, name) as stream:
        assert stream.read() == b"<html>v2"
    with pytest.raises(InvalidObjectKeyError):
        store.write_artifact(run.run.id, "manifest.json", b"{}", "application/json")
    with pytest.raises(RunNotFoundError):
        store.write_artifact(new_id("run"), name, b"x", "text/html")
    with pytest.raises(RunNotFoundError):
        store.open_artifact(new_id("run"), name)
    with pytest.raises(ObjectNotFoundError):
        store.open_artifact(run.run.id, "logs/run.log")


# ---------------------------------------------------------------- maintenance and tags


def test_delete_run(store: BlobResultStore, run: RunManifest) -> None:
    other = make_manifest()
    store.create_run(other)
    store.write_trial(run.run.id, make_trial(run.run.id))
    store.write_trace(run.run.id, new_id("trl"), [b"x\n"])
    store.delete_run(run.run.id)
    assert [s.run_id for s in store.list_runs()] == [other.run.id]
    assert list(store.objects.list(f"runs/{run.run.id}/")) == []
    store.delete_run(run.run.id)  # idempotent
    with pytest.raises(RunNotFoundError):
        store.get_run(run.run.id)


def _experiment() -> Experiment:
    baseline, candidate = new_id("run"), new_id("run")
    return Experiment(
        id=new_id("exp"),
        created_at=STARTED,
        baseline_run_id=baseline,
        run_ids=(baseline, candidate),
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


def test_write_and_get_experiment(store: BlobResultStore) -> None:
    experiment = _experiment()
    store.write_experiment(experiment)
    assert store.get_experiment(experiment.id) == experiment
    path = _store_dir(store) / "experiments" / f"{experiment.id}.json"
    assert path.is_file()
    assert path.read_text(encoding="utf-8").endswith("}\n")
    with pytest.raises(ExperimentAlreadyExistsError, match="already exists"):
        store.write_experiment(experiment)


def _decision() -> GateDecision:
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
        signature=None,
        created_at=STARTED,
    )


def test_write_and_get_gate_decision(store: BlobResultStore) -> None:
    decision = _decision()
    store.write_gate_decision(decision)
    assert store.get_gate_decision(decision.id) == decision
    assert decision.signature is None
    path = _store_dir(store) / "gate-decisions" / f"{decision.id}.json"
    assert path.is_file()
    assert path.read_text(encoding="utf-8").endswith("}\n")
    with pytest.raises(GateDecisionAlreadyExistsError, match="already exists"):
        store.write_gate_decision(decision)


def test_missing_gate_decision(store: BlobResultStore) -> None:
    with pytest.raises(GateDecisionNotFoundError, match="no gate decision"):
        store.get_gate_decision(new_id("gdc"))
    with pytest.raises(InvalidObjectKeyError, match="not a gate decision id"):
        store.get_gate_decision("not-an-id")


def test_list_gate_decisions_newest_first_and_skips_corrupt(
    store: BlobResultStore, caplog: pytest.LogCaptureFixture
) -> None:
    first, second = _decision(), _decision()
    store.write_gate_decision(first)
    store.write_gate_decision(second)
    broken = new_id("gdc")
    store.objects.put(f"gate-decisions/{broken}.json", b'{"leak": "sk-leaked"}')
    with caplog.at_level(logging.WARNING, logger="agenttrust.store"):
        listed = store.list_gate_decisions()
    assert [item.id for item in listed] == [second.id, first.id]
    assert broken in caplog.text
    assert "sk-leaked" not in caplog.text


def _override(decision_id: str) -> GateOverride:
    return GateOverride(
        id=new_id("ovr"),
        decision_id=decision_id,
        justification="accepted for this release window",
        approver="ada",
        expires_at=datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC),
        created_at=STARTED,
    )


def test_write_and_get_gate_override_leaves_the_decision(store: BlobResultStore) -> None:
    decision = _decision()
    store.write_gate_decision(decision)
    override = _override(decision.id)
    store.write_gate_override(override)
    assert store.get_gate_override(override.id) == override
    assert store.get_gate_decision(decision.id) == decision
    path = _store_dir(store) / "gate-overrides" / f"{override.id}.json"
    assert path.is_file()
    assert path.read_text(encoding="utf-8").endswith("}\n")
    with pytest.raises(GateOverrideAlreadyExistsError, match="already exists"):
        store.write_gate_override(override)
    assert store.get_gate_decision(decision.id) == decision


def test_an_override_requires_the_decision(store: BlobResultStore) -> None:
    with pytest.raises(GateDecisionNotFoundError, match="no gate decision"):
        store.write_gate_override(_override(new_id("gdc")))
    assert not (_store_dir(store) / "gate-overrides").exists()


def test_missing_gate_override(store: BlobResultStore) -> None:
    with pytest.raises(GateOverrideNotFoundError, match="no gate override"):
        store.get_gate_override(new_id("ovr"))
    with pytest.raises(InvalidObjectKeyError, match="not a gate override id"):
        store.get_gate_override("not-an-id")


def test_list_gate_overrides_newest_first_and_skips_corrupt(
    store: BlobResultStore, caplog: pytest.LogCaptureFixture
) -> None:
    decision = _decision()
    store.write_gate_decision(decision)
    first, second = _override(decision.id), _override(decision.id)
    store.write_gate_override(first)
    store.write_gate_override(second)
    broken = new_id("ovr")
    store.objects.put(f"gate-overrides/{broken}.json", b'{"leak": "sk-leaked"}')
    with caplog.at_level(logging.WARNING, logger="agenttrust.store"):
        listed = store.list_gate_overrides()
    assert [item.id for item in listed] == [second.id, first.id]
    assert broken in caplog.text
    assert "sk-leaked" not in caplog.text


def _calibration() -> JudgeCalibrationRecord:
    return JudgeCalibrationRecord(
        id=new_id("cal"),
        rubric="rubrics/refund_quality.yaml",
        judge="haiku",
        state="calibrated",
        kappa=0.8,
        ci_low=0.7,
        ci_high=0.9,
        created_at=STARTED,
    )


def test_write_and_get_judge_calibration(store: BlobResultStore) -> None:
    record = _calibration()
    store.write_judge_calibration(record)
    assert store.get_judge_calibration(record.id) == record
    path = _store_dir(store) / "calibrations" / f"{record.id}.json"
    assert path.read_text(encoding="utf-8").endswith("}\n")
    with pytest.raises(JudgeCalibrationAlreadyExistsError, match="already exists"):
        store.write_judge_calibration(record)


def test_a_stale_calibration_is_not_stored(store: BlobResultStore) -> None:
    with pytest.raises(ValueError, match="never stored"):
        store.write_judge_calibration(_calibration().model_copy(update={"state": "stale"}))


def test_missing_judge_calibration(store: BlobResultStore) -> None:
    with pytest.raises(JudgeCalibrationNotFoundError, match="no judge calibration"):
        store.get_judge_calibration(new_id("cal"))
    with pytest.raises(InvalidObjectKeyError, match="not a judge calibration id"):
        store.get_judge_calibration("not-an-id")


def test_list_judge_calibrations_skips_corrupt(
    store: BlobResultStore, caplog: pytest.LogCaptureFixture
) -> None:
    record = _calibration()
    store.write_judge_calibration(record)
    broken = new_id("cal")
    store.objects.put(f"calibrations/{broken}.json", b'{"leak": "sk-leaked"}')
    with caplog.at_level(logging.WARNING, logger="agenttrust.store"):
        listed = store.list_judge_calibrations()
    assert [item.id for item in listed] == [record.id]
    assert broken in caplog.text
    assert "sk-leaked" not in caplog.text


def _benchmark_result() -> BenchmarkResult:
    return BenchmarkResult(
        id=new_id("ben"),
        benchmark="zoo-dev",
        platform_version="0.0.0",
        spec_hash="sha256:" + "ab" * 32,
        seed=1,
        started_at=STARTED,
        finished_at=STARTED,
        recall=Recall(overall=Proportion(n=0)),
        false_positives=FalsePositives(rate=Proportion(n=0)),
        coverage=tuple(
            CodeCoverage(code=code, category=failure.category, status="not_measured")
            for code, failure in TAXONOMY.items()
        ),
    )


def test_write_and_get_benchmark_result(store: BlobResultStore) -> None:
    result = _benchmark_result()
    store.write_benchmark_result(result)
    assert store.get_benchmark_result(result.id) == result
    path = _store_dir(store) / "benchmarks" / f"{result.id}.json"
    assert path.read_text(encoding="utf-8").endswith("}\n")
    assert path.parent.stat().st_mode & 0o777 == 0o700
    with pytest.raises(BenchmarkResultAlreadyExistsError, match="already exists"):
        store.write_benchmark_result(result)


def test_missing_benchmark_result(store: BlobResultStore) -> None:
    with pytest.raises(BenchmarkResultNotFoundError, match="no benchmark result"):
        store.get_benchmark_result(new_id("ben"))
    with pytest.raises(InvalidObjectKeyError, match="not a benchmark result id"):
        store.get_benchmark_result("not-an-id")


def test_list_gate_decisions_can_keep_one_gate(store: BlobResultStore) -> None:
    production = _decision()
    staging = _decision().model_copy(update={"id": new_id("gdc"), "gate_id": "staging"})
    store.write_gate_decision(production)
    store.write_gate_decision(staging)
    listed = store.list_gate_decisions(gate_id="staging")
    assert [item.id for item in listed] == [staging.id]


def test_missing_experiment(store: BlobResultStore) -> None:
    with pytest.raises(ExperimentNotFoundError, match="no experiment"):
        store.get_experiment(new_id("exp"))
    with pytest.raises(InvalidObjectKeyError, match="not an experiment id"):
        store.get_experiment("not-an-id")


def test_list_experiments_newest_first_and_skips_corrupt(
    store: BlobResultStore, caplog: pytest.LogCaptureFixture
) -> None:
    first, second = _experiment(), _experiment()
    store.write_experiment(first)
    store.write_experiment(second)
    broken = new_id("exp")
    store.objects.put(
        f"experiments/{broken}.json",
        b'{"leak": "sk-leaked"}',
    )
    with caplog.at_level(logging.WARNING, logger="agenttrust.store"):
        listed = store.list_experiments()
    assert [item.id for item in listed] == [second.id, first.id]
    assert broken in caplog.text
    assert "sk-leaked" not in caplog.text


def test_a_tag_points_at_a_run_and_moving_it_replaces_that_run(
    store: BlobResultStore, run: RunManifest
) -> None:
    other = make_manifest()
    store.create_run(other)
    store.set_tag("prod-current", run.run.id)
    assert store.resolve_tag("prod-current") == run.run.id
    stored = store.objects.get("tags/prod-current")
    assert stored == f"{run.run.id}\n".encode()

    store.set_tag("prod-current", other.run.id)
    assert store.resolve_tag("prod-current") == other.run.id
    assert store.objects.get("tags/prod-current") == f"{other.run.id}\n".encode()
    assert store.list_tags() == [("prod-current", other.run.id)]


def test_a_missing_tag_and_a_bad_name_are_rejected(
    store: BlobResultStore, run: RunManifest
) -> None:
    with pytest.raises(TagNotFoundError, match="not set"):
        store.resolve_tag("prod-current")
    with pytest.raises(InvalidObjectKeyError, match="lowercase"):
        store.set_tag("Prod", run.run.id)
    with pytest.raises(RunNotFoundError, match="no run"):
        store.set_tag("prod-current", new_id("run"))


def test_a_corrupt_tag_is_skipped_without_its_contents(
    store: BlobResultStore, caplog: pytest.LogCaptureFixture
) -> None:
    store.objects.put("tags/kept", b"sk-leaked-tag")
    with caplog.at_level(logging.WARNING, logger="agenttrust.store"):
        assert store.list_tags() == []
    assert "kept" in caplog.text
    assert "sk-leaked-tag" not in caplog.text
    with pytest.raises(CorruptRecordError, match="does not contain a run id"):
        store.resolve_tag("kept")


# ---------------------------------------------------------------- configuration snapshot

SECRET_MANIFEST = (
    MANIFEST.replace(
        "    name: small-model\n",
        "    name: ${AGENT_MODEL:-small-model}\n    params:\n      api_key: ${secret:API_KEY}\n",
    )
    + "suites:\n  - suites/functional.yaml\n"
)
CANARY = "sk-proj-AT-CANARY-5f1e2d"


@pytest.fixture
def project_root(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "suites").mkdir(parents=True)
    (root / "agenttrust.yaml").write_text(SECRET_MANIFEST, encoding="utf-8")
    (root / "suites" / "functional.yaml").write_text(
        SUITE.format(name="functional"), encoding="utf-8"
    )
    return root


def test_snapshot_stores_raw_uninterpolated_bytes(project_root: Path) -> None:
    project = load_project_or_raise(project_root, LoadOptions(environ={"API_KEY": CANARY}))
    # The loaded project holds the resolved secret in memory; the store never does.
    assert project.manifest.agent.model.params.model_dump()["api_key"] == CANARY
    store = open_local_store(project_root, environ={})
    snapshot = config_snapshot(project)
    manifest = make_manifest().model_copy(update={"config_snapshot": snapshot})
    store.create_run(manifest)
    assert write_config_snapshot(store, manifest.run.id, project) == snapshot

    run_dir = project_root / ".agenttrust" / "runs" / manifest.run.id
    for path in ["agenttrust.yaml", "suites/functional.yaml"]:
        assert (run_dir / "config" / path).read_bytes() == (project_root / path).read_bytes()
    assert b"${secret:API_KEY}" in (run_dir / "config" / "agenttrust.yaml").read_bytes()
    assert [f.path for f in snapshot.files] == ["agenttrust.yaml", "suites/functional.yaml"]
    assert {v.name: v.value for v in snapshot.variables} == {
        "AGENT_MODEL": "small-model",
        "API_KEY": None,
    }
    for file in (project_root / ".agenttrust").rglob("*"):
        if file.is_file():
            assert CANARY.encode() not in file.read_bytes(), file


def test_snapshot_rejects_files_changed_after_loading(project_root: Path) -> None:
    project = load_project_or_raise(project_root, LoadOptions(environ={"API_KEY": CANARY}))
    store = open_local_store(project_root, environ={})
    manifest = make_manifest()
    store.create_run(manifest)
    (project_root / "suites" / "functional.yaml").write_text("changed\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="changed after the project was loaded"):
        write_config_snapshot(store, manifest.run.id, project)


def test_list_experiments_stops_at_the_limit_and_skips_a_vanished_record(
    store: BlobResultStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second, third = _experiment(), _experiment(), _experiment()
    for experiment in (first, second, third):
        store.write_experiment(experiment)
    assert [item.id for item in store.list_experiments(limit=2)] == [third.id, second.id]

    read = store.get_experiment

    def vanished(experiment_id: str) -> Experiment:
        if experiment_id == third.id:  # deleted between the listing and the read
            raise ExperimentNotFoundError(experiment_id)
        return read(experiment_id)

    monkeypatch.setattr(store, "get_experiment", vanished)
    assert [item.id for item in store.list_experiments()] == [second.id, first.id]


def test_tag_listing_ignores_nested_keys(store: BlobResultStore, run: RunManifest) -> None:
    store.set_tag("prod-current", run.run.id)
    store.objects.put("tags/old/prod-current", run.run.id.encode())
    assert store.list_tags() == [("prod-current", run.run.id)]


def test_record_listings_skip_a_record_deleted_after_listing(
    store: BlobResultStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    decision = _decision()
    store.write_gate_decision(decision)
    override = _override(decision.id)
    store.write_gate_override(override)
    calibration = _calibration()
    store.write_judge_calibration(calibration)

    def gone_decision(decision_id: str) -> GateDecision:
        raise GateDecisionNotFoundError(decision_id)

    def gone_override(override_id: str) -> GateOverride:
        raise GateOverrideNotFoundError(override_id)

    def gone_calibration(calibration_id: str) -> JudgeCalibrationRecord:
        raise JudgeCalibrationNotFoundError(calibration_id)

    monkeypatch.setattr(store, "get_gate_decision", gone_decision)
    monkeypatch.setattr(store, "get_gate_override", gone_override)
    monkeypatch.setattr(store, "get_judge_calibration", gone_calibration)
    assert store.list_gate_decisions() == []
    assert store.list_gate_overrides() == []
    assert store.list_judge_calibrations() == []


def test_a_corrupt_cached_judgment_is_a_miss(
    store: BlobResultStore, caplog: pytest.LogCaptureFixture
) -> None:
    key = "a" * 64
    store.objects.put(f"cache/judge/{key}.json", b'{"leak": "sk-leaked"}')
    with caplog.at_level(logging.WARNING, logger="agenttrust.store"):
        assert store.get_cached_judgment(key) is None
    assert "ignoring a cached judgment" in caplog.text
    assert "sk-leaked" not in caplog.text
