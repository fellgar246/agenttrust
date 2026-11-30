"""Cassettes: writing, reading, finding recorded calls and keeping secrets out."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agenttrust_core.errors import CassetteError, CassetteMissError
from agenttrust_core.llm import (
    CassetteHeader,
    CassetteRecorder,
    ChatMessage,
    ModelRequest,
    ModelResponse,
    Occurrences,
    cassette_path,
    read_cassette,
    request_key,
    write_cassette,
)
from agenttrust_core.models.domain import TokenUsage
from agenttrust_core.redaction import Redactor

RECORDED = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


def _header() -> CassetteHeader:
    return CassetteHeader(provider="openai", model="gpt-5-mini", seed=7, recorded_at=RECORDED)


def _request(text: str = "Where is order 1002?") -> ModelRequest:
    return ModelRequest(messages=(ChatMessage(role="user", content=text),))


def _response(text: str = "It shipped.") -> ModelResponse:
    return ModelResponse(
        message=ChatMessage(role="assistant", content=text),
        finish_reason="stop",
        usage=TokenUsage(input_tokens=12, output_tokens=4),
        model_resolved="gpt-5-mini-2025-08-07",
        source="live",
    )


def _key(request: ModelRequest) -> str:
    return request_key("openai", "gpt-5-mini", request)


def test_the_path_is_suite_and_case_under_the_directory(tmp_path: Path) -> None:
    path = cassette_path(tmp_path, "cassettes", "functional", "order-status")
    assert path == tmp_path / "cassettes" / "functional" / "order-status.jsonl"


def test_a_recorded_cassette_replays_exactly(tmp_path: Path) -> None:
    recorder = CassetteRecorder(_header())
    first, second = _request(), _request("Refund order 1001.")
    recorder.record(1, _key(first), first, _response())
    recorder.record(1, _key(first), first, _response("Still shipped."))  # asked again
    recorder.record(2, _key(second), second, _response("Refunded."))
    path = tmp_path / "cassettes" / "functional" / "order-status.jsonl"
    write_cassette(path, recorder.header, recorder.entries)

    cassette = read_cassette(path)
    assert cassette.header == _header()
    assert cassette.entries == recorder.entries
    assert [entry.occurrence for entry in cassette.entries] == [0, 1, 0]
    again = cassette.response(1, _key(first), 1)
    assert again.message.content == "Still shipped."
    assert again.source == "replay"
    recorded = recorder.entries[1].response
    assert again.model_dump(exclude={"source"}) == recorded.model_dump(exclude={"source"})
    assert not list(path.parent.glob(".*.tmp"))


def test_a_call_that_was_not_recorded_is_a_miss(tmp_path: Path) -> None:
    path = tmp_path / "c.jsonl"
    write_cassette(path, _header(), ())
    cassette = read_cassette(path)
    with pytest.raises(CassetteMissError, match="agenttrust run --record") as caught:
        cassette.response(1, _key(_request()), 0)
    assert caught.value.code == "llm.cassette_miss"


def test_a_missing_cassette_is_a_miss(tmp_path: Path) -> None:
    with pytest.raises(CassetteMissError, match="no cassette at"):
        read_cassette(tmp_path / "nope.jsonl")


def test_known_secret_values_never_reach_the_file(tmp_path: Path) -> None:
    planted = "AT-CANARY-0123456789abcdef-registered"
    recorder = CassetteRecorder(_header())
    leaky = _request(f"the value is {planted}")
    recorder.record(1, _key(leaky), leaky, _response())
    path = tmp_path / "c.jsonl"
    write_cassette(path, recorder.header, recorder.entries, secrets=Redactor([planted]))
    assert planted not in path.read_text(encoding="utf-8")


def test_occurrences_count_per_attempt_and_request_across_threads() -> None:
    occurrences = Occurrences()
    seen: list[int] = []
    lock = threading.Lock()

    def ask() -> None:
        value = occurrences.next(1, "k")
        with lock:
            seen.append(value)

    threads = [threading.Thread(target=ask) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(seen) == list(range(20))
    assert occurrences.next(2, "k") == 0
    assert occurrences.next(1, "other") == 0


def _lines(*items: object) -> str:
    return "\n".join(item if isinstance(item, str) else json.dumps(item) for item in items) + "\n"


def _entry(attempt: int = 1, occurrence: int = 0) -> dict[str, object]:
    request = _request()
    entry = CassetteRecorder(_header()).record(attempt, _key(request), request, _response())
    data: dict[str, object] = entry.model_dump(mode="json")
    data["occurrence"] = occurrence
    return data


def test_tool_lines_are_reserved_and_skipped(tmp_path: Path) -> None:
    path = tmp_path / "c.jsonl"
    header = _header().model_dump(mode="json")
    path.write_text(_lines(header, "", {"kind": "tool", "anything": 1}, _entry()), "utf-8")
    assert len(read_cassette(path).entries) == 1


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("", "the cassette is empty"),
        ("not json\n", ":1: not JSON"),
        (_lines(_entry()), ":1: the first line must be the header"),
        (_lines([1, 2]), ":1: the first line must be the header"),
        (_lines({"kind": "header", "format": 2}), ":1: format"),
        ("HEADER\n" + _lines({"kind": "model"}), ":2: attempt"),
        ("HEADER\n" + _lines({"kind": "llm"}), ":2: unknown line kind 'llm'"),
        ("HEADER\n" + _lines(_entry(), _entry()), ":3: the same call is recorded twice"),
    ],
)
def test_an_invalid_cassette_names_the_line(tmp_path: Path, body: str, reason: str) -> None:
    header = json.dumps(_header().model_dump(mode="json"))
    path = tmp_path / "c.jsonl"
    path.write_text(body.replace("HEADER", header), encoding="utf-8")
    with pytest.raises(CassetteError, match=reason) as caught:
        read_cassette(path)
    assert caught.value.code == "llm.cassette_invalid"


def test_a_failed_write_leaves_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "c.jsonl"

    def broken(self: Path, target: Path) -> Path:
        raise OSError("disk full")

    monkeypatch.setattr(Path, "replace", broken)
    with pytest.raises(OSError, match="disk full"):
        write_cassette(path, _header(), ())
    assert list(tmp_path.iterdir()) == []
