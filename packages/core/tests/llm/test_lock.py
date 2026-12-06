"""The cassette lock: writing it, updating it and refusing a replay that drifted."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agenttrust_core.errors import CassetteError, CassetteLockError
from agenttrust_core.llm.cassettes import CassetteHeader, write_cassette
from agenttrust_core.llm.lock import (
    _read_entries,
    check_lock,
    file_digest,
    lock_cassettes,
    update_lock,
    verify_lock,
)
from agenttrust_core.models.base import Sha256Digest

RECORDED = "2026-11-30T12:00:00Z"


def _header() -> CassetteHeader:
    return CassetteHeader.model_validate(
        {
            "kind": "header",
            "format": 1,
            "provider": "openai",
            "model": "m",
            "seed": 1,
            "recorded_at": RECORDED,
        }
    )


def _cassette(directory: Path, relative: str, seed: int = 1) -> Path:
    path = directory / relative
    header = _header().model_copy(update={"seed": seed})
    write_cassette(path, header, ())
    return path


def test_the_lock_lists_every_cassette_sorted(tmp_path: Path) -> None:
    first = _cassette(tmp_path, "functional/order-status.jsonl")
    second = _cassette(tmp_path, "functional/refund.jsonl", seed=2)
    lock = lock_cassettes(tmp_path)
    text = lock.read_text(encoding="utf-8")
    assert text.endswith("\n")
    payload = json.loads(text)
    assert payload["format"] == 1
    assert list(payload["cassettes"]) == [
        "functional/order-status.jsonl",
        "functional/refund.jsonl",
    ]
    assert payload["cassettes"]["functional/order-status.jsonl"] == file_digest(first)
    assert payload["cassettes"]["functional/refund.jsonl"] == file_digest(second)
    assert not list(tmp_path.glob(".*.tmp"))
    digest = verify_lock(tmp_path, ("functional/refund.jsonl", "functional/order-status.jsonl"))
    assert digest == file_digest(lock)


def test_an_invalid_cassette_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "functional" / "broken.jsonl"
    path.parent.mkdir()
    path.write_text("{}\n", encoding="utf-8")
    with pytest.raises(CassetteError):
        lock_cassettes(tmp_path)
    assert not (tmp_path / "cassettes.lock").exists()


def test_recording_updates_written_entries_and_drops_missing_files(tmp_path: Path) -> None:
    kept = _cassette(tmp_path, "functional/kept.jsonl")
    gone = _cassette(tmp_path, "functional/gone.jsonl")
    rewritten = _cassette(tmp_path, "functional/rewritten.jsonl")
    lock_cassettes(tmp_path)
    gone.unlink()
    write_cassette(rewritten, _header().model_copy(update={"seed": 9}), ())
    digest = update_lock(tmp_path, (rewritten,))
    payload = json.loads((tmp_path / "cassettes.lock").read_text(encoding="utf-8"))
    assert set(payload["cassettes"]) == {
        "functional/kept.jsonl",
        "functional/rewritten.jsonl",
    }
    assert payload["cassettes"]["functional/kept.jsonl"] == file_digest(kept)
    assert payload["cassettes"]["functional/rewritten.jsonl"] == file_digest(rewritten)
    assert digest == file_digest(tmp_path / "cassettes.lock")


def test_a_missing_lock_an_unlisted_cassette_and_a_changed_file_are_refused(
    tmp_path: Path,
) -> None:
    with pytest.raises(CassetteLockError, match="no cassette lock") as missing:
        verify_lock(tmp_path, ("functional/order.jsonl",))
    assert "agenttrust cassettes lock" in str(missing.value)
    assert "--record" in str(missing.value)

    path = _cassette(tmp_path, "functional/order.jsonl")
    lock_cassettes(tmp_path)
    with pytest.raises(CassetteLockError, match="is not in the cassette lock"):
        verify_lock(tmp_path, ("functional/other.jsonl",))

    path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(CassetteLockError, match="does not match"):
        verify_lock(tmp_path, ("functional/order.jsonl",))


def test_a_listed_cassette_that_is_gone_is_reported_missing(tmp_path: Path) -> None:
    path = _cassette(tmp_path, "functional/order.jsonl")
    lock_cassettes(tmp_path)
    check_lock(tmp_path)
    path.unlink()
    with pytest.raises(CassetteLockError, match="is in the cassette lock but missing"):
        verify_lock(tmp_path, ("functional/order.jsonl",))


def test_a_lock_that_is_not_the_format_is_refused(tmp_path: Path) -> None:
    lock = tmp_path / "cassettes.lock"
    lock.write_text("{}\n", encoding="utf-8")
    with pytest.raises(CassetteLockError, match="not a cassette lock"):
        verify_lock(tmp_path, ())
    lock.write_text(json.dumps({"format": 2, "cassettes": {}}) + "\n", encoding="utf-8")
    with pytest.raises(CassetteLockError, match="format 1"):
        verify_lock(tmp_path, ())
    lock.write_text("not json\n", encoding="utf-8")
    with pytest.raises(CassetteLockError, match="not a cassette lock"):
        verify_lock(tmp_path, ())
    with pytest.raises(CassetteLockError, match="not a cassette lock"):
        check_lock(tmp_path)
    lock.unlink()
    check_lock(tmp_path)


def test_reading_a_missing_lock_names_the_file(tmp_path: Path) -> None:
    with pytest.raises(CassetteLockError, match="no cassette lock"):
        _read_entries(tmp_path / "cassettes.lock")


def test_a_failed_write_removes_the_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cassette(tmp_path, "functional/order.jsonl")

    def broken(self: Path, target: Path) -> Path:
        raise OSError("disk full")

    monkeypatch.setattr(Path, "replace", broken)
    with pytest.raises(OSError, match="disk full"):
        lock_cassettes(tmp_path)
    assert list(tmp_path.rglob(".*.tmp")) == []


def test_a_lock_whose_entries_are_not_digests_is_refused(tmp_path: Path) -> None:
    lock = tmp_path / "cassettes.lock"
    lock.write_text(
        json.dumps({"format": 1, "cassettes": {"a.jsonl": "nope"}}) + "\n", encoding="utf-8"
    )
    with pytest.raises(CassetteLockError, match="not a cassette lock"):
        verify_lock(tmp_path, ())
    assert isinstance(file_digest(lock), str)
    digest: Sha256Digest = file_digest(lock)
    assert digest.startswith("sha256:")
