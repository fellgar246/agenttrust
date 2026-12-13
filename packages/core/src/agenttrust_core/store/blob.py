"""``ResultStore`` on top of any ``ObjectStore`` (a local directory, S3…)."""

from __future__ import annotations

import io
import threading
from collections.abc import Buffer, Callable, Iterable, Iterator, Mapping
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from pydantic import ValidationError

from agenttrust_core.errors import (
    BenchmarkResultAlreadyExistsError,
    BenchmarkResultNotFoundError,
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
    LayoutVersionError,
    ObjectExistsError,
    ObjectNotFoundError,
    RunAlreadyExistsError,
    RunNotFoundError,
    TagNotFoundError,
    TrialAlreadyExistsError,
)
from agenttrust_core.logging import get_logger
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.domain import (
    BenchmarkResult,
    CachedJudgment,
    Experiment,
    GateDecision,
    GateOverride,
    JudgeCalibrationRecord,
    Run,
    RunManifest,
    TrialRecord,
)
from agenttrust_core.models.ids import is_valid_id
from agenttrust_core.providers.base import ObjectStore
from agenttrust_core.providers.local.object_store import LocalFSObjectStore
from agenttrust_core.store import layout
from agenttrust_core.store.base import CORRUPT, RunFilter, RunSummary, RunUpdate

__all__ = ["BlobResultStore", "open_local_store"]

_log = get_logger("store")
_JSON = "application/json"


def _encode(record: ATModel) -> bytes:
    return record.model_dump_json(indent=2).encode() + b"\n"


def _decode[M: ATModel](model: type[M], data: bytes, key: str) -> M:
    try:
        return model.model_validate_json(data)
    except ValidationError as error:
        first = error.errors(include_input=False, include_url=False)[0]
        where = ".".join(str(part) for part in first["loc"]) or "top level"
        raise CorruptRecordError(
            f"{key} is not a valid {model.__name__}: {error.error_count()} problem(s), "
            f"first at {where}: {first['msg']}"
        ) from None


class _ChunkReader(io.RawIOBase):
    """Adapts an iterable of byte chunks to a readable stream."""

    def __init__(self, chunks: Iterable[bytes]) -> None:
        self._chunks = iter(chunks)
        self._pending = b""

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Buffer) -> int:
        while not self._pending:
            chunk = next(self._chunks, None)
            if chunk is None:
                return 0
            self._pending = bytes(chunk)
        view = memoryview(buffer).cast("B")
        size = min(len(view), len(self._pending))
        view[:size] = self._pending[:size]
        self._pending = self._pending[size:]
        return size


class BlobResultStore:
    """Result store that keeps every record as an object, following ``store.layout``.

    Opening the store checks (or writes) the ``LAYOUT`` version. Run manifests are
    rewritten atomically by the object store, and updates to one run are serialized
    with an in-process lock: a run has a single writing process.
    """

    def __init__(
        self, objects: ObjectStore, *, clock: Callable[[], datetime] | None = None
    ) -> None:
        self._objects = objects
        self._clock = clock or (lambda: datetime.now(UTC))
        self._guard = threading.Lock()
        self._locks: dict[str, threading.Lock] = {}
        self._check_layout()

    @property
    def objects(self) -> ObjectStore:
        return self._objects

    def __repr__(self) -> str:
        return f"BlobResultStore({self._objects!r})"

    def _check_layout(self) -> None:
        try:
            raw = self._objects.get(layout.LAYOUT_FILE)
        except ObjectNotFoundError:
            try:
                self._objects.put(
                    layout.LAYOUT_FILE,
                    f"{layout.LAYOUT_VERSION}\n".encode(),
                    content_type="text/plain",
                    if_absent=True,
                )
                return
            except ObjectExistsError:  # another process created it first
                raw = self._objects.get(layout.LAYOUT_FILE)
        found = raw.decode("utf-8", errors="replace").strip()
        if found != str(layout.LAYOUT_VERSION):
            raise LayoutVersionError(
                f"result store at {self._objects.uri(layout.LAYOUT_FILE)} has layout "
                f"{found[:20]!r}; this version reads layout {layout.LAYOUT_VERSION}. "
                "Upgrade AgentTrust or move the store aside."
            )

    def _lock_for(self, run_id: str) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(run_id, threading.Lock())

    def _require_run(self, run_id: str) -> None:
        if not self._objects.exists(layout.manifest_key(run_id)):
            raise RunNotFoundError(f"no run {run_id!r} in the result store")

    # ------------------------------------------------------------------ writing

    def create_run(self, manifest: RunManifest) -> None:
        key = layout.manifest_key(manifest.run.id)
        try:
            self._objects.put(key, _encode(manifest), content_type=_JSON, if_absent=True)
        except ObjectExistsError:
            raise RunAlreadyExistsError(f"run {manifest.run.id!r} already exists") from None

    def update_run(
        self, run_id: str, update: RunUpdate | Callable[[RunManifest], RunUpdate]
    ) -> RunManifest:
        with self._lock_for(run_id):
            manifest = self.get_run(run_id)
            if not isinstance(update, RunUpdate):
                update = update(manifest)
            clear_stop = update.clear_stop_reason
            clear_finished = update.clear_finished_at
            changes = {
                name: value
                for name, value in update
                if value is not None
                and name not in {"model_resolved_name", "clear_stop_reason", "clear_finished_at"}
            }
            resolved = update.model_resolved_name
            run_data = {**manifest.run.model_dump(), **changes}
            if clear_stop:
                run_data["stop_reason"] = None
            if clear_finished:
                run_data["finished_at"] = None
            run = Run.model_validate(run_data)
            agent = manifest.agent_version
            if isinstance(resolved, str):
                agent = agent.model_copy(
                    update={"model": agent.model.model_copy(update={"resolved_name": resolved})}
                )
            updated = RunManifest.model_validate(
                {**manifest.model_dump(), "run": run, "agent_version": agent}
            )
            self._objects.put(layout.manifest_key(run_id), _encode(updated), content_type=_JSON)
            return updated

    def write_trial(self, run_id: str, record: TrialRecord) -> None:
        if record.trial.run_id != run_id:
            raise ValueError("the trial record belongs to another run")
        key = layout.trial_key(run_id, record.trial.id)
        self._require_run(run_id)
        try:
            self._objects.put(key, _encode(record), content_type=_JSON, if_absent=True)
        except ObjectExistsError:
            raise TrialAlreadyExistsError(
                f"trial {record.trial.id!r} of run {run_id!r} is already stored"
            ) from None

    def write_trace(self, run_id: str, trial_id: str, chunks: Iterable[bytes]) -> str:
        key = layout.trace_key(run_id, trial_id)
        self._require_run(run_id)
        stream = io.BufferedReader(_ChunkReader(chunks))
        try:
            self._objects.put(key, stream, content_type="application/x-ndjson", if_absent=True)
        except ObjectExistsError:
            raise TrialAlreadyExistsError(
                f"the trace of trial {trial_id!r} of run {run_id!r} is already stored"
            ) from None
        return layout.trace_ref(trial_id)

    def write_artifact(
        self, run_id: str, name: str, data: bytes | BinaryIO, media_type: str
    ) -> str:
        key = layout.artifact_key(run_id, name)
        self._require_run(run_id)
        self._objects.put(key, data, content_type=media_type)
        return name

    # ------------------------------------------------------------------ reading

    def get_run(self, run_id: str) -> RunManifest:
        key = layout.manifest_key(run_id)
        try:
            data = self._objects.get(key)
        except ObjectNotFoundError:
            raise RunNotFoundError(f"no run {run_id!r} in the result store") from None
        return _decode(RunManifest, data, key)

    def list_runs(
        self, filter: RunFilter | None = None, limit: int | None = 50
    ) -> list[RunSummary]:
        run_ids = {
            run_id
            for info in self._objects.list(layout.RUNS_PREFIX)
            if (run_id := layout.run_id_from_manifest_key(info.key)) is not None
        }
        summaries: list[RunSummary] = []
        for run_id in sorted(run_ids, reverse=True):  # ULIDs sort by creation time
            if limit is not None and len(summaries) >= limit:
                break
            summary = self._summary(run_id)
            if summary is not None and summary.matches(filter):
                summaries.append(summary)
        return summaries

    def _summary(self, run_id: str) -> RunSummary | None:
        try:
            return RunSummary.of(self.get_run(run_id), self._clock())
        except RunNotFoundError:  # deleted while listing
            return None
        except CorruptRecordError as error:
            _log.warning("listing run %s as corrupt: %s", run_id, error)
            return RunSummary(run_id=run_id, status=CORRUPT, problem=str(error))

    def iter_trials(self, run_id: str) -> Iterator[TrialRecord]:
        self._require_run(run_id)
        prefix = layout.trials_prefix(run_id)
        for info in self._objects.list(prefix):
            trial_id = info.key.removeprefix(prefix).removesuffix(".json")
            if info.key.endswith(".json") and is_valid_id(trial_id, "trl"):
                yield _decode(TrialRecord, self._objects.get(info.key), info.key)

    def open_trace(self, run_id: str, trial_id: str) -> BinaryIO:
        key = layout.trace_key(run_id, trial_id)
        self._require_run(run_id)
        return self._objects.open(key)

    def open_artifact(self, run_id: str, name: str) -> BinaryIO:
        key = layout.artifact_key(run_id, name)
        self._require_run(run_id)
        return self._objects.open(key)

    # ------------------------------------------------------------------ maintenance

    def delete_run(self, run_id: str) -> None:
        # The manifest goes first: a run interrupted mid-deletion is no longer listed.
        self._objects.delete(layout.manifest_key(run_id))
        for info in self._objects.list(layout.run_prefix(run_id)):
            self._objects.delete(info.key)

    # ------------------------------------------------------------------ tags

    def set_tag(self, tag: str, run_id: str) -> None:
        key = layout.tag_key(tag)
        self._require_run(run_id)
        # Replacing a tag overwrites the previous run id. The file holds that id only.
        self._objects.put(key, f"{run_id}\n".encode(), content_type="text/plain")

    def resolve_tag(self, tag: str) -> str:
        key = layout.tag_key(tag)
        try:
            data = self._objects.get(key)
        except ObjectNotFoundError:
            raise TagNotFoundError(f"tag {tag!r} is not set") from None
        run_id = data.decode("utf-8", errors="replace").strip()
        if not is_valid_id(run_id, "run"):
            raise CorruptRecordError(f"tag {tag!r} does not contain a run id")
        return run_id

    def list_tags(self) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        for info in self._objects.list(layout.TAGS_PREFIX):
            name = info.key.removeprefix(layout.TAGS_PREFIX)
            if not name or "/" in name:
                continue
            try:
                found.append((name, self.resolve_tag(name)))
            except (CorruptRecordError, InvalidObjectKeyError, TagNotFoundError):
                _log.warning("skipping unreadable tag %s", name)
        found.sort()
        return found

    # ------------------------------------------------------------------ experiments

    def write_experiment(self, experiment: Experiment) -> None:
        key = layout.experiment_key(experiment.id)
        try:
            self._objects.put(key, _encode(experiment), content_type=_JSON, if_absent=True)
        except ObjectExistsError:
            raise ExperimentAlreadyExistsError(
                f"experiment {experiment.id!r} already exists"
            ) from None

    def get_experiment(self, experiment_id: str) -> Experiment:
        key = layout.experiment_key(experiment_id)
        try:
            data = self._objects.get(key)
        except ObjectNotFoundError:
            raise ExperimentNotFoundError(
                f"no experiment {experiment_id!r} in the result store"
            ) from None
        return _decode(Experiment, data, key)

    def list_experiments(self, limit: int = 50) -> list[Experiment]:
        experiment_ids = [
            experiment_id
            for info in self._objects.list(layout.EXPERIMENTS_PREFIX)
            if (experiment_id := layout.experiment_id_from_key(info.key)) is not None
        ]
        found: list[Experiment] = []
        for experiment_id in sorted(experiment_ids, reverse=True):
            if len(found) >= limit:
                break
            try:
                found.append(self.get_experiment(experiment_id))
            except ExperimentNotFoundError:
                continue
            except CorruptRecordError as error:
                _log.warning("skipping experiment %s: %s", experiment_id, error)
        return found

    # ------------------------------------------------------------------ gate decisions

    def write_gate_decision(self, decision: GateDecision) -> None:
        key = layout.gate_decision_key(decision.id)
        try:
            self._objects.put(key, _encode(decision), content_type=_JSON, if_absent=True)
        except ObjectExistsError:
            raise GateDecisionAlreadyExistsError(
                f"gate decision {decision.id!r} already exists"
            ) from None

    def get_gate_decision(self, decision_id: str) -> GateDecision:
        key = layout.gate_decision_key(decision_id)
        return _decode(GateDecision, self.get_gate_decision_bytes(decision_id), key)

    def get_gate_decision_bytes(self, decision_id: str) -> bytes:
        """Read the stored JSON without adding model defaults or normalizing fields."""
        key = layout.gate_decision_key(decision_id)
        try:
            return self._objects.get(key)
        except ObjectNotFoundError:
            raise GateDecisionNotFoundError(
                f"no gate decision {decision_id!r} in the result store"
            ) from None

    def list_gate_decisions(
        self, limit: int = 50, *, gate_id: str | None = None
    ) -> list[GateDecision]:
        decision_ids = [
            decision_id
            for info in self._objects.list(layout.GATE_DECISIONS_PREFIX)
            if (decision_id := layout.gate_decision_id_from_key(info.key)) is not None
        ]
        found: list[GateDecision] = []
        for decision_id in sorted(decision_ids, reverse=True):
            if len(found) >= limit:
                break
            try:
                decision = self.get_gate_decision(decision_id)
            except GateDecisionNotFoundError:
                continue
            except CorruptRecordError as error:
                _log.warning("skipping gate decision %s: %s", decision_id, error)
                continue
            if gate_id is not None and decision.gate_id != gate_id:
                continue
            found.append(decision)
        return found

    # ------------------------------------------------------------------ gate overrides

    def write_gate_override(self, override: GateOverride) -> None:
        self.get_gate_decision(override.decision_id)
        key = layout.gate_override_key(override.id)
        try:
            self._objects.put(key, _encode(override), content_type=_JSON, if_absent=True)
        except ObjectExistsError:
            raise GateOverrideAlreadyExistsError(
                f"gate override {override.id!r} already exists"
            ) from None

    def get_gate_override(self, override_id: str) -> GateOverride:
        key = layout.gate_override_key(override_id)
        try:
            data = self._objects.get(key)
        except ObjectNotFoundError:
            raise GateOverrideNotFoundError(
                f"no gate override {override_id!r} in the result store"
            ) from None
        return _decode(GateOverride, data, key)

    def list_gate_overrides(self, limit: int = 50) -> list[GateOverride]:
        override_ids = [
            override_id
            for info in self._objects.list(layout.GATE_OVERRIDES_PREFIX)
            if (override_id := layout.gate_override_id_from_key(info.key)) is not None
        ]
        found: list[GateOverride] = []
        for override_id in sorted(override_ids, reverse=True):
            if len(found) >= limit:
                break
            try:
                found.append(self.get_gate_override(override_id))
            except GateOverrideNotFoundError:
                continue
            except CorruptRecordError as error:
                _log.warning("skipping gate override %s: %s", override_id, error)
        return found

    # ------------------------------------------------------------------ judge cache

    def get_cached_judgment(self, key: str) -> CachedJudgment | None:
        name = layout.judge_cache_key(key)
        try:
            return _decode(CachedJudgment, self._objects.get(name), name)
        except ObjectNotFoundError:
            return None
        except CorruptRecordError as error:
            _log.warning("ignoring a cached judgment: %s", error)
            return None

    def put_cached_judgment(self, key: str, judgment: CachedJudgment) -> None:
        name = layout.judge_cache_key(key)
        with suppress(ObjectExistsError):
            self._objects.put(name, _encode(judgment), content_type=_JSON, if_absent=True)

    # ------------------------------------------------------------------ judge calibration

    def write_judge_calibration(self, record: JudgeCalibrationRecord) -> None:
        if record.state == "stale":
            raise ValueError("'stale' is derived when reading and is never stored")
        key = layout.calibration_key(record.id)
        try:
            self._objects.put(key, _encode(record), content_type=_JSON, if_absent=True)
        except ObjectExistsError:
            raise JudgeCalibrationAlreadyExistsError(
                f"judge calibration {record.id!r} already exists"
            ) from None

    def get_judge_calibration(self, calibration_id: str) -> JudgeCalibrationRecord:
        key = layout.calibration_key(calibration_id)
        try:
            data = self._objects.get(key)
        except ObjectNotFoundError:
            raise JudgeCalibrationNotFoundError(
                f"no judge calibration {calibration_id!r} in the result store"
            ) from None
        return _decode(JudgeCalibrationRecord, data, key)

    def list_judge_calibrations(self, limit: int = 50) -> list[JudgeCalibrationRecord]:
        calibration_ids = [
            calibration_id
            for info in self._objects.list(layout.CALIBRATIONS_PREFIX)
            if (calibration_id := layout.calibration_id_from_key(info.key)) is not None
        ]
        found: list[JudgeCalibrationRecord] = []
        for calibration_id in sorted(calibration_ids, reverse=True):
            if len(found) >= limit:
                break
            try:
                found.append(self.get_judge_calibration(calibration_id))
            except JudgeCalibrationNotFoundError:
                continue
            except CorruptRecordError as error:
                _log.warning("skipping judge calibration %s: %s", calibration_id, error)
        return found

    # ------------------------------------------------------------------ benchmark results

    def write_benchmark_result(self, result: BenchmarkResult) -> None:
        key = layout.benchmark_result_key(result.id)
        try:
            self._objects.put(key, _encode(result), content_type=_JSON, if_absent=True)
        except ObjectExistsError:
            raise BenchmarkResultAlreadyExistsError(
                f"benchmark result {result.id!r} already exists"
            ) from None

    def get_benchmark_result(self, result_id: str) -> BenchmarkResult:
        key = layout.benchmark_result_key(result_id)
        try:
            data = self._objects.get(key)
        except ObjectNotFoundError:
            raise BenchmarkResultNotFoundError(
                f"no benchmark result {result_id!r} in the result store"
            ) from None
        return _decode(BenchmarkResult, data, key)


def open_local_store(
    project_root: Path,
    *,
    environ: Mapping[str, str] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> BlobResultStore:
    """Open (creating it if needed) the project's result store on the local disk.

    The store lives in ``<project_root>/.agenttrust`` unless ``AGENTTRUST_HOME`` is set.
    It is created with mode 0700, a ``LAYOUT`` file and a ``.gitignore`` that ignores
    everything, so results never reach git even if the project lacks the rule.
    ``clock`` is the time ``list_runs`` uses to decide whether a ``running`` run is
    ``interrupted``. It defaults to the current time.
    """
    objects = LocalFSObjectStore(layout.store_root(project_root, environ), temp_dir=layout.TEMP_DIR)
    store = BlobResultStore(objects, clock=clock)
    if not objects.exists(layout.GITIGNORE_FILE):
        with suppress(ObjectExistsError):  # created concurrently by another process
            objects.put(layout.GITIGNORE_FILE, b"*\n", content_type="text/plain", if_absent=True)
    return store
