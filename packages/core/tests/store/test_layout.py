"""Layout of ``.agenttrust/``: location, version file, permissions and record keys."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from agenttrust_core.errors import InvalidObjectKeyError, LayoutVersionError
from agenttrust_core.models.ids import new_id
from agenttrust_core.providers.local import LocalFSObjectStore
from agenttrust_core.store import BlobResultStore, ResultStore, layout, open_local_store


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_layout_created_with_permissions(tmp_path: Path) -> None:
    store = open_local_store(tmp_path, environ={})
    root = tmp_path / ".agenttrust"
    assert isinstance(store, ResultStore)
    assert (root / "LAYOUT").read_bytes() == b"1\n"
    assert (root / ".gitignore").read_bytes() == b"*\n"
    assert _mode(root) == 0o700
    assert _mode(root / "tmp") == 0o700
    assert _mode(root / "LAYOUT") == 0o600
    assert _mode(root / ".gitignore") == 0o600


def test_reopening_keeps_the_layout(tmp_path: Path) -> None:
    open_local_store(tmp_path, environ={})
    (tmp_path / ".agenttrust" / ".gitignore").write_text("*\n# kept\n", encoding="utf-8")
    store = open_local_store(tmp_path, environ={})
    assert (tmp_path / ".agenttrust" / ".gitignore").read_text(encoding="utf-8") == "*\n# kept\n"
    assert repr(store) == f"BlobResultStore({store.objects!r})"


@pytest.mark.parametrize("content", [b"2\n", b"", b"one", b"\xff\xfe"])
def test_unknown_layout_is_rejected(tmp_path: Path, content: bytes) -> None:
    root = tmp_path / ".agenttrust"
    root.mkdir()
    (root / "LAYOUT").write_bytes(content)
    with pytest.raises(LayoutVersionError, match="this version reads layout 1"):
        open_local_store(tmp_path, environ={})


def test_layout_written_concurrently_is_read_back(tmp_path: Path) -> None:
    objects = LocalFSObjectStore(tmp_path)
    original_get = objects.get
    calls = 0

    def get_after_another_process_wrote(key: str) -> bytes:
        nonlocal calls
        calls += 1
        if calls == 1:
            objects.put(key, b"1\n")  # created between our read and our write
            return original_get("missing")
        return original_get(key)

    objects.get = get_after_another_process_wrote  # type: ignore[method-assign]
    BlobResultStore(objects)
    assert calls == 2


@pytest.mark.parametrize(
    ("home", "expected"),
    [
        (None, "project/.agenttrust"),
        ("", "project/.agenttrust"),
        ("results", "project/results"),
        ("../shared/results", "project/../shared/results"),
    ],
)
def test_store_root(tmp_path: Path, home: str | None, expected: str) -> None:
    environ = {} if home is None else {"AGENTTRUST_HOME": home}
    assert layout.store_root(tmp_path / "project", environ) == tmp_path / expected


def test_store_root_absolute_home_and_process_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTTRUST_HOME", str(tmp_path / "ci-results"))
    assert layout.store_root(tmp_path / "project") == tmp_path / "ci-results"
    store = open_local_store(tmp_path / "project")
    assert store.objects.exists("LAYOUT")
    assert (tmp_path / "ci-results" / "LAYOUT").is_file()


def test_record_keys() -> None:
    run_id, trial_id = new_id("run"), new_id("trl")
    assert layout.manifest_key(run_id) == f"runs/{run_id}/manifest.json"
    assert layout.trial_key(run_id, trial_id) == f"runs/{run_id}/trials/{trial_id}.json"
    assert layout.trace_ref(trial_id) == f"traces/{trial_id}.jsonl"
    assert layout.trace_key(run_id, trial_id) == f"runs/{run_id}/traces/{trial_id}.jsonl"
    assert layout.artifact_key(run_id, "reports/report.html") == (
        f"runs/{run_id}/reports/report.html"
    )
    experiment_id = new_id("exp")
    decision_id = new_id("gdc")
    override_id = new_id("ovr")
    calibration_id = new_id("cal")
    assert layout.tag_key("prod-current") == "tags/prod-current"
    assert layout.experiment_key(experiment_id) == f"experiments/{experiment_id}.json"
    assert layout.experiment_id_from_key(layout.experiment_key(experiment_id)) == experiment_id
    assert layout.gate_decision_key(decision_id) == f"gate-decisions/{decision_id}.json"
    assert layout.gate_decision_id_from_key(layout.gate_decision_key(decision_id)) == decision_id
    assert layout.gate_override_key(override_id) == f"gate-overrides/{override_id}.json"
    assert layout.gate_override_id_from_key(layout.gate_override_key(override_id)) == override_id
    assert layout.calibration_key(calibration_id) == f"calibrations/{calibration_id}.json"
    assert layout.calibration_id_from_key(layout.calibration_key(calibration_id)) == calibration_id
    benchmark_id = new_id("ben")
    assert layout.benchmark_result_key(benchmark_id) == f"benchmarks/{benchmark_id}.json"
    assert layout.run_id_from_manifest_key(layout.manifest_key(run_id)) == run_id


@pytest.mark.parametrize(
    "key",
    [
        "runs/run_x/manifest.json",
        "runs/manifest.json",
        "other/run_01JD3Z0000000000000000000A/manifest.json",
        "runs/run_01JD3Z0000000000000000000A/trials/manifest.json",
        "runs/run_01JD3Z0000000000000000000A/other.json",
    ],
)
def test_keys_that_are_not_run_manifests(key: str) -> None:
    assert layout.run_id_from_manifest_key(key) is None


@pytest.mark.parametrize("bad_id", ["", "run_lowercase", "../x", "trl_01JD3Z0000000000000000000A"])
def test_malformed_run_ids_are_rejected(bad_id: str) -> None:
    with pytest.raises(InvalidObjectKeyError, match="not a run id"):
        layout.manifest_key(bad_id)


def test_malformed_experiment_ids_are_rejected() -> None:
    with pytest.raises(InvalidObjectKeyError, match="not an experiment id"):
        layout.experiment_key("exp_lowercase")
    assert layout.experiment_id_from_key("experiments/notes.txt") is None


def test_malformed_gate_decision_ids_are_rejected() -> None:
    with pytest.raises(InvalidObjectKeyError, match="not a gate decision id"):
        layout.gate_decision_key("gdc_lowercase")
    assert layout.gate_decision_id_from_key("gate-decisions/notes.txt") is None
    assert layout.gate_decision_id_from_key("gate-decisions/not-an-id.json") is None


@pytest.mark.parametrize(
    "key",
    ["gate-overrides/notes.txt", "gate-overrides/a/b.json", "runs/x.json", "gate-overrides/x.json"],
)
def test_keys_that_are_not_gate_overrides(key: str) -> None:
    assert layout.gate_override_id_from_key(key) is None


@pytest.mark.parametrize(
    "key",
    ["calibrations/notes.txt", "calibrations/a/b.json", "runs/x.json", "calibrations/x.json"],
)
def test_keys_that_are_not_judge_calibrations(key: str) -> None:
    assert layout.calibration_id_from_key(key) is None


def test_malformed_trial_ids_are_rejected() -> None:
    with pytest.raises(InvalidObjectKeyError, match="not a trial id"):
        layout.trial_key(new_id("run"), "../../manifest")


@pytest.mark.parametrize(
    "name",
    ["manifest.json", "trials/t.json", "traces/x.jsonl", "reports", "cache/x", "reports/../x"],
)
def test_artifacts_stay_in_their_sections(name: str) -> None:
    with pytest.raises(InvalidObjectKeyError):
        layout.artifact_key(new_id("run"), name)


def test_an_experiment_key_with_a_bad_id_is_not_an_experiment() -> None:
    assert layout.experiment_id_from_key("experiments/not-an-id.json") is None
