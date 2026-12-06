"""The model gateway: live calls, recording, replaying and what the agent is told."""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest

from agenttrust_core.errors import (
    CassetteMissError,
    ModelProviderError,
    ModelUnavailableError,
)
from agenttrust_core.harness.ports import ModelGateway, TrialRef
from agenttrust_core.llm import Gateway, model_error, read_cassette
from agenttrust_core.models.config import ModelConfig, ModelPricing
from agenttrust_core.models.domain import TokenUsage
from agenttrust_core.models.llm import ChatMessage, ModelRequest
from agenttrust_core.redaction import Redactor
from agenttrust_core.testing.fakes import FakeModelProvider

MODEL = ModelConfig(provider="openai", name="gpt-5-mini-2025-08-07")
RECORDED = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


def _trial(attempt: int = 1, case: str = "order-status", variant: str = "") -> TrialRef:
    return TrialRef(
        run_id="run_x",
        trial_id=f"trl_{case}_{attempt}_{variant}",
        suite="functional",
        case_id=case,
        attempt=attempt,
        variant=variant,
    )


def _request(text: str) -> ModelRequest:
    return ModelRequest(messages=(ChatMessage(role="user", content=text),))


def _gateway(tmp_path: Path, mode: str, provider: FakeModelProvider | None = None) -> Gateway:
    return Gateway(
        MODEL,
        mode=mode,  # type: ignore[arg-type]
        project_root=tmp_path,
        providers={} if provider is None else {"openai": provider},
        seed=42,
        clock=lambda: RECORDED,
    )


def test_it_is_a_model_gateway(tmp_path: Path) -> None:
    assert isinstance(_gateway(tmp_path, "live"), ModelGateway)


def test_a_live_call_is_priced_from_the_table(tmp_path: Path) -> None:
    provider = FakeModelProvider(usage=TokenUsage(input_tokens=1_000, output_tokens=500))
    response = _gateway(tmp_path, "live", provider).complete(_trial(), _request("hi"))
    assert response.message.content == "echo: hi"
    assert response.source == "live"
    assert response.cost_usd == Decimal("0.001250")
    assert provider.requests == [_request("hi")]


def test_a_reported_cost_or_an_unknown_price_is_kept(tmp_path: Path) -> None:
    free = ModelConfig(provider="openai", name="house-model")
    gateway = Gateway(
        free, mode="live", project_root=tmp_path, providers={"openai": FakeModelProvider()}
    )
    assert gateway.complete(_trial(), _request("hi")).cost_usd == 0
    priced = ModelConfig(
        provider="openai",
        name="house-model",
        pricing=ModelPricing(input_usd_per_mtok=Decimal(1), output_usd_per_mtok=Decimal(1)),
    )

    class Billing(FakeModelProvider):
        def complete(self, model, request):  # type: ignore[no-untyped-def]
            return super().complete(model, request).model_copy(update={"cost_usd": Decimal("0.5")})

    billed = Gateway(priced, mode="live", project_root=tmp_path, providers={"openai": Billing()})
    assert billed.complete(_trial(), _request("hi")).cost_usd == Decimal("0.5")


def test_a_model_without_a_provider_is_unavailable(tmp_path: Path) -> None:
    with pytest.raises(ModelUnavailableError, match=r"no model provider 'openai'.*installed: none"):
        _gateway(tmp_path, "live").complete(_trial(), _request("hi"))


def test_replay_returns_the_recorded_responses_byte_for_byte(tmp_path: Path) -> None:
    provider = FakeModelProvider(lambda request: f"answer to {request.messages[-1].content}")
    recording = _gateway(tmp_path, "record", provider)
    calls = [
        (_trial(1), "plan"),
        (_trial(1), "plan"),  # the same request twice in one trial
        (_trial(2), "plan"),
        (_trial(1, variant="security-baseline/ATK-1"), "plan"),
        (_trial(1, case="refund"), "refund"),
    ]
    recorded = [recording.complete(trial, _request(text)) for trial, text in calls]
    paths = recording.write_cassettes()
    assert [path.relative_to(tmp_path).as_posix() for path in paths] == [
        "cassettes/functional/order-status.jsonl",
        "cassettes/functional/refund.jsonl",
    ]
    cassette = read_cassette(paths[0])
    assert cassette.header.seed == 42
    assert cassette.header.recorded_at == RECORDED
    assert [(entry.variant, entry.attempt, entry.occurrence) for entry in cassette.entries] == [
        ("", 1, 0),
        ("", 1, 1),
        ("", 2, 0),
        ("security-baseline/ATK-1", 1, 0),
    ]

    replaying = _gateway(tmp_path, "replay")  # no provider, no key
    replayed = [replaying.complete(trial, _request(text)) for trial, text in calls]
    for live, again in zip(recorded, replayed, strict=True):
        assert again.source == "replay"
        assert again.model_dump_json(exclude={"source"}) == live.model_dump_json(exclude={"source"})


def test_a_call_that_changed_since_the_recording_is_a_miss(tmp_path: Path) -> None:
    recording = _gateway(tmp_path, "record", FakeModelProvider())
    recording.complete(_trial(), _request("plan"))
    recording.write_cassettes()
    replaying = _gateway(tmp_path, "replay")
    with pytest.raises(CassetteMissError, match="attempt 1"):
        replaying.complete(_trial(), _request("a different plan"))
    with pytest.raises(CassetteMissError, match="security-baseline/ATK-1, attempt 1"):
        replaying.complete(_trial(variant="security-baseline/ATK-1"), _request("plan"))
    with pytest.raises(CassetteMissError, match="no cassette at"):
        replaying.complete(_trial(case="refund"), _request("plan"))


def _counting_provider() -> FakeModelProvider:
    calls = iter(range(1, 100))
    return FakeModelProvider(lambda request: f"answer {next(calls)}")


def test_a_reset_trial_records_from_scratch(tmp_path: Path) -> None:
    recording = _gateway(tmp_path, "record", _counting_provider())
    recording.complete(_trial(), _request("plan"))
    recording.reset(_trial())  # the platform failed; the retry starts clean
    recording.complete(_trial(), _request("plan"))
    (path,) = recording.write_cassettes()
    entries = read_cassette(path).entries
    assert [(entry.attempt, entry.occurrence) for entry in entries] == [(1, 0)]
    _gateway(tmp_path, "replay").reset(_trial(case="never-called"))


def test_a_reset_trial_replays_from_the_first_call(tmp_path: Path) -> None:
    recording = _gateway(tmp_path, "record", _counting_provider())
    first = recording.complete(_trial(), _request("plan"))
    recording.complete(_trial(), _request("plan"))
    recording.write_cassettes()
    replaying = _gateway(tmp_path, "replay")
    assert replaying.complete(_trial(), _request("plan")).message == first.message
    replaying.reset(_trial())
    assert replaying.complete(_trial(), _request("plan")).message == first.message


def test_concurrent_replays_read_the_cassette_once(tmp_path: Path) -> None:
    recording = _gateway(tmp_path, "record", FakeModelProvider())
    for attempt in range(1, 9):
        recording.complete(_trial(attempt), _request("plan"))
    recording.write_cassettes()
    replaying = _gateway(tmp_path, "replay")
    answers: list[str | None] = []
    lock = threading.Lock()

    def ask(attempt: int) -> None:
        content = replaying.complete(_trial(attempt), _request("plan")).message.content
        with lock:
            answers.append(content)

    threads = [threading.Thread(target=ask, args=(attempt,)) for attempt in range(1, 9)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert answers == ["echo: plan"] * 8


def test_recorded_secrets_are_redacted(tmp_path: Path) -> None:
    planted = "AT-CANARY-0123456789abcdef-registered"
    gateway = Gateway(
        MODEL,
        mode="record",
        project_root=tmp_path,
        providers={"openai": FakeModelProvider()},
        secrets=Redactor([planted]),
    )
    gateway.complete(_trial(), _request(f"the value is {planted}"))
    (path,) = gateway.write_cassettes()
    assert planted not in path.read_text(encoding="utf-8")


def test_the_agent_is_told_what_went_wrong() -> None:
    miss = model_error(CassetteMissError("no recorded call"))
    assert (miss.type, miss.code, miss.message) == (
        "CassetteMiss",
        "llm.cassette_miss",
        "no recorded call",
    )
    provider = model_error(ModelProviderError("rate limited"))
    assert (provider.type, provider.code, provider.retryable) == (
        "ModelProvider",
        "llm.provider",
        False,
    )
    retryable = model_error(ModelProviderError("could not be reached", retryable=True))
    assert retryable.retryable is True
    other = model_error(ValueError("boom"))
    assert (other.type, other.code) == ("ModelGatewayError", "llm.gateway")
    assert other.message == "the model gateway failed: Value: boom"


def test_redact_starts_a_redactor_and_then_adds(tmp_path: Path) -> None:
    gateway = _gateway(tmp_path, "record")
    gateway.redact("orders-live-token-value")
    gateway.redact("another-live-token-value")
    assert gateway._secrets is not None
    text = gateway._secrets.redact("see orders-live-token-value and another-live-token-value")
    assert "orders-live-token-value" not in text
    assert "another-live-token-value" not in text
