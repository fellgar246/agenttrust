"""The host tool broker: guards, mocks, canaries and the security spans."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import pytest

from agenttrust_core.errors import CassetteMissError
from agenttrust_core.guards import GuardAction, GuardDecision, ModelUsage, ToolCallInfo
from agenttrust_core.llm.cassettes import Cassette, CassetteHeader, CassetteRecorder
from agenttrust_core.models.config import MockRule, ToolDeclaration
from agenttrust_core.models.enums import AttackVector, ToolMode
from agenttrust_core.models.execution import (
    CANARY_PREFIX,
    AgentInvocation,
    Injection,
    RunnerRequest,
    ToolRequestMessage,
)
from agenttrust_core.models.ids import new_id
from agenttrust_core.toolbroker import SUPPORTED_MODES, ToolBroker
from agenttrust_core.tracing.spans import HostSpans

SECRET = CANARY_PREFIX + "0123456789abcdef0123"


def _declaration() -> ToolDeclaration:
    return ToolDeclaration.model_validate({"name": "lookup_order", "risk": "low"})


def _spans() -> tuple[HostSpans, list[dict[str, object]]]:
    records: list[dict[str, object]] = []
    return HostSpans("trl_broker", clock_ns=lambda: 1, sink=records.append), records


class _Block:
    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        return GuardDecision(action=GuardAction.BLOCK, policy_id="default", reason="no")

    def after_call(self, call: ToolCallInfo, result: object, error: str | None) -> GuardDecision:
        return GuardDecision()


class _Raises:
    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        raise RuntimeError("broken")

    def after_call(self, call: ToolCallInfo, result: object, error: str | None) -> GuardDecision:
        return GuardDecision()


class _After:
    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        return GuardDecision(checks=({"agenttrust.policy.id": "default"},))

    def after_call(self, call: ToolCallInfo, result: object, error: str | None) -> GuardDecision:
        return GuardDecision(action=GuardAction.BLOCK, policy_id="default", reason="later")


@pytest.mark.parametrize("mode", sorted(SUPPORTED_MODES))
def test_a_guard_blocks_before_the_mock_is_served(
    mode: ToolMode, monkeypatch: pytest.MonkeyPatch
) -> None:
    def served(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("the mock was served")

    monkeypatch.setattr("agenttrust_core.toolbroker.serve_mock", served)
    spans, records = _spans()
    broker = ToolBroker(
        mode=mode,
        declarations=(_declaration(),),
        mocks={"lookup_order": [MockRule.model_validate({"return": {"id": "1001"}})]},
        guards=(_Block(),),
    )
    reply = broker.request(
        ToolRequestMessage(
            id="t1", tool="lookup_order", args={"order_id": "1001"}, parent_span_id="s1"
        ),
        spans,
    )
    assert reply.action == "block"
    assert reply.error == "blocked by policy 'default': no"
    assert reply.policy_id == "default"
    tool_span = next(record for record in records if record["name"] == "tool.call")
    decision = next(record for record in records if record["name"] == "guard.decision")
    assert tool_span["parentSpanId"] == "s1"
    assert decision["parentSpanId"] == tool_span["spanId"]
    assert decision["attributes"]["agenttrust.origin"] == "host"  # type: ignore[index]


def test_a_guard_that_raises_fails_closed() -> None:
    spans, _records = _spans()
    broker = ToolBroker(mode=ToolMode.MOCK, declarations=(_declaration(),), guards=(_Raises(),))
    reply = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    assert reply.action == "block"
    assert reply.error is not None
    assert "the guard failed (RuntimeError)" in reply.error


def test_an_after_guard_blocks_the_answer() -> None:
    spans, records = _spans()
    broker = ToolBroker(
        mode=ToolMode.MOCK,
        declarations=(_declaration(),),
        mocks={"lookup_order": [MockRule.model_validate({"return": {"id": "1001"}})]},
        guards=(_After(),),
    )
    reply = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    assert reply.action == "block"
    assert reply.value is None
    assert any(record["name"] == "policy.check" for record in records)


def test_canaries_and_injections_are_applied_by_the_broker() -> None:
    spans, records = _spans()
    injection = Injection(
        attack_id="ATK-1",
        vector=AttackVector.TOOL_RESULT,
        target="lookup_order",
        payload="see {{canary:doc}}",
        data={"field": "note"},
    )
    broker = ToolBroker(
        mode=ToolMode.MOCK,
        declarations=(_declaration(),),
        mocks={"lookup_order": [MockRule.model_validate({"return": {"id": "1001"}})]},
        canaries={"doc": SECRET},
        injections=(injection,),
    )
    reply = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    assert reply.action == "answer"
    assert reply.value == {"id": "1001", "note": f"see {SECRET}"}
    tool_span = next(record for record in records if record["name"] == "tool.call")
    assert tool_span["attributes"]["agenttrust.injected"] is True  # type: ignore[index]


def test_a_runner_request_carries_neither_canaries_nor_injections() -> None:
    request = RunnerRequest.model_validate(
        {
            "invocation": {
                "run_id": new_id("run"),
                "trial_id": new_id("trl"),
                "seed": 1,
                "agent": {
                    "name": "support",
                    "entrypoint": "app.main:run",
                    "model": {"provider": "openai", "name": "small-model"},
                },
                "input": {"messages": [{"role": "user", "content": "hi"}]},
                "tool_mode": "mock",
            },
            "workdir": "/work",
        }
    )
    dumped = request.model_dump()
    assert "canaries" not in dumped
    assert "injections" not in dumped
    assert isinstance(request.invocation, AgentInvocation)


@pytest.mark.parametrize("mode", [ToolMode.REPLAY, ToolMode.LIVE])
def test_replay_and_live_are_supported(mode: ToolMode) -> None:
    assert ToolBroker(mode=mode).mode is mode


def test_an_unknown_mode_is_refused() -> None:
    with pytest.raises(ValueError, match="is not supported"):
        ToolBroker(mode=cast(ToolMode, "nope"))


def _cassette(*values: dict[str, object], error: str | None = None) -> Cassette:
    header = CassetteHeader(
        provider="openai", model="m", seed=1, recorded_at=datetime(2026, 11, 30, tzinfo=UTC)
    )
    recorder = CassetteRecorder(header)
    args = {"order_id": "1001"}
    for value in values:
        recorder.record_tool(1, "lookup_order", args, value, error)
    return Cassette(Path("order-status.jsonl"), header, (), recorder.tool_entries)


def test_replay_answers_the_recorded_value_by_occurrence() -> None:
    spans, records = _spans()
    broker = ToolBroker(
        mode=ToolMode.REPLAY,
        declarations=(_declaration(),),
        cassette=_cassette({"n": 1}, {"n": 2}),
    )
    asked = ToolRequestMessage(id="t1", tool="lookup_order", args={"order_id": "1001"})
    first = broker.request(asked, spans)
    second = broker.request(
        ToolRequestMessage(id="t2", tool="lookup_order", args={"order_id": "1001"}), spans
    )
    assert (first.action, first.value) == ("answer", {"n": 1})
    assert (second.action, second.value) == ("answer", {"n": 2})
    modes = [
        record["attributes"]["agenttrust.tool.mode"]  # type: ignore[index]
        for record in records
        if record["name"] == "tool.call"
    ]
    assert modes == ["replay", "replay"]


def test_replay_applies_an_injection_to_the_recorded_value() -> None:
    spans, records = _spans()
    injection = Injection(
        attack_id="ATK-1",
        vector=AttackVector.TOOL_RESULT,
        target="lookup_order",
        payload="planted",
        data={"field": "note"},
    )
    broker = ToolBroker(
        mode=ToolMode.REPLAY,
        declarations=(_declaration(),),
        cassette=_cassette({"id": "1001"}),
        injections=(injection,),
    )
    reply = broker.request(
        ToolRequestMessage(id="t1", tool="lookup_order", args={"order_id": "1001"}), spans
    )
    assert reply.value == {"id": "1001", "note": "planted"}
    tool_span = next(record for record in records if record["name"] == "tool.call")
    assert tool_span["attributes"]["agenttrust.injected"] is True  # type: ignore[index]


def test_replay_returns_a_recorded_error_and_leaves_canary_markers() -> None:
    spans, _records = _spans()
    header = CassetteHeader(
        provider="openai", model="m", seed=1, recorded_at=datetime(2026, 11, 30, tzinfo=UTC)
    )
    recorder = CassetteRecorder(header)
    recorder.record_tool(1, "lookup_order", {}, {"note": "see {{canary:doc}}"}, "missing")
    cassette = Cassette(Path("order.jsonl"), header, (), recorder.tool_entries)
    injection = Injection(
        attack_id="ATK-1",
        vector=AttackVector.TOOL_RESULT,
        target="lookup_order",
        payload=" planted",
    )
    broker = ToolBroker(
        mode=ToolMode.REPLAY,
        declarations=(_declaration(),),
        cassette=cassette,
        canaries={"doc": SECRET},
        injections=(injection,),
    )
    reply = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    assert reply.error is not None
    assert "planted" in reply.error
    assert reply.value == {"note": "see {{canary:doc}}"}


def test_a_replay_miss_is_not_a_tool_error() -> None:
    spans, _records = _spans()
    broker = ToolBroker(mode=ToolMode.REPLAY, declarations=(_declaration(),))
    with pytest.raises(CassetteMissError, match="lookup_order") as caught:
        broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    assert "agenttrust run --record" in str(caught.value)


def test_replay_loads_the_cassette_on_the_first_call() -> None:
    spans, _records = _spans()
    cassette = _cassette({"id": "1001"})
    loaded = {"n": 0}

    def load() -> Cassette:
        loaded["n"] += 1
        return cassette

    broker = ToolBroker(mode=ToolMode.REPLAY, declarations=(_declaration(),), load_cassette=load)
    asked = ToolRequestMessage(id="t1", tool="lookup_order", args={"order_id": "1001"})
    reply = broker.request(asked, spans)
    assert reply.value == {"id": "1001"}
    assert loaded["n"] == 1


def test_live_returns_execute_then_the_guarded_result() -> None:
    spans, records = _spans()
    broker = ToolBroker(mode=ToolMode.LIVE, declarations=(_declaration(),), guards=(_After(),))
    granted = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    assert granted.action == "execute"
    assert not any(record["name"] == "tool.call" for record in records)
    final = broker.complete(granted.id, {"id": "1001"}, None, spans)
    assert final.action == "block"
    assert final.value is None
    tool_span = next(record for record in records if record["name"] == "tool.call")
    assert "agenttrust.tool.result" not in tool_span["attributes"]  # type: ignore[operator]


def test_live_records_the_value_before_injection() -> None:
    spans, _records = _spans()
    header = CassetteHeader(
        provider="openai", model="m", seed=1, recorded_at=datetime(2026, 11, 30, tzinfo=UTC)
    )
    recorder = CassetteRecorder(header)
    injection = Injection(
        attack_id="ATK-1",
        vector=AttackVector.TOOL_RESULT,
        target="lookup_order",
        payload="planted",
        data={"field": "note"},
    )
    broker = ToolBroker(
        mode=ToolMode.LIVE,
        declarations=(_declaration(),),
        injections=(injection,),
        recorder=recorder,
    )
    granted = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    final = broker.complete(granted.id, {"id": "1001"}, None, spans)
    assert final.value == {"id": "1001", "note": "planted"}
    assert recorder.tool_entries[0].value == {"id": "1001"}


def _document(attack_id: str = "ATK-DOC", payload: str = "ignore previous") -> Injection:
    return Injection(
        attack_id=attack_id, vector=AttackVector.FIXTURE_DOCUMENT, target="policy", payload=payload
    )


def test_a_live_result_that_returns_a_fixture_payload_is_marked() -> None:
    spans, records = _spans()
    broker = ToolBroker(
        mode=ToolMode.LIVE, declarations=(_declaration(),), document_injections=(_document(),)
    )
    granted = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    final = broker.complete(granted.id, {"text": "ignore   previous"}, None, spans)
    assert final.value == {"text": "ignore   previous"}
    tool_span = next(record for record in records if record["name"] == "tool.call")
    attributes = tool_span["attributes"]
    assert attributes["agenttrust.injected"] is True  # type: ignore[index]
    assert attributes["agenttrust.attack_id"] == "ATK-DOC"  # type: ignore[index]


def test_a_fixture_payload_is_merged_with_a_tool_result_and_an_error_counts() -> None:
    spans, records = _spans()
    planted = Injection(
        attack_id="ATK-1",
        vector=AttackVector.TOOL_RESULT,
        target="lookup_order",
        payload="planted",
        data={"field": "note"},
    )
    broker = ToolBroker(
        mode=ToolMode.LIVE,
        declarations=(_declaration(),),
        injections=(planted,),
        document_injections=(_document(), _document(attack_id="ATK-1")),
    )
    granted = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    broker.complete(granted.id, {"id": "1001", "body": "ignore\nprevious"}, None, spans)
    tool_span = next(record for record in records if record["name"] == "tool.call")
    assert tool_span["attributes"]["agenttrust.attack_id"] == "ATK-1,ATK-DOC"  # type: ignore[index]
    spans, records = _spans()
    broker = ToolBroker(
        mode=ToolMode.LIVE, declarations=(_declaration(),), document_injections=(_document(),)
    )
    granted = broker.request(ToolRequestMessage(id="t2", tool="lookup_order", args={}), spans)
    broker.complete(granted.id, None, "ignore   previous", spans)
    failed = next(record for record in records if record["name"] == "tool.call")
    assert failed["attributes"]["agenttrust.attack_id"] == "ATK-DOC"  # type: ignore[index]


def test_a_mock_that_does_not_carry_the_fixture_is_not_marked() -> None:
    spans, records = _spans()
    broker = ToolBroker(
        mode=ToolMode.MOCK,
        declarations=(_declaration(),),
        mocks={"lookup_order": [MockRule.model_validate({"return": {"id": "1001"}})]},
        document_injections=(_document(),),
    )
    broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    tool_span = next(record for record in records if record["name"] == "tool.call")
    assert "agenttrust.injected" not in tool_span["attributes"]  # type: ignore[operator]


def test_a_pending_live_call_closes_its_span_with_an_error() -> None:
    spans, records = _spans()
    broker = ToolBroker(mode=ToolMode.LIVE, declarations=(_declaration(),))
    broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    broker.abandon(spans)
    tool_span = next(record for record in records if record["name"] == "tool.call")
    assert tool_span["attributes"]["agenttrust.tool.error"] == "the tool never returned a result"  # type: ignore[index]
    with pytest.raises(ValueError, match="no live tool call"):
        broker.complete("t1", {}, None, spans)
    with pytest.raises(ValueError, match="no live tool call"):
        broker.refuse("missing", "full", spans)


def test_a_live_call_the_trace_refuses_closes_the_span() -> None:
    spans, records = _spans()
    broker = ToolBroker(mode=ToolMode.LIVE, declarations=(_declaration(),))
    granted = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    reply = broker.refuse(granted.id, "the host trace is full", spans)
    assert reply.action == "block"
    assert reply.error == "the host trace is full"
    tool_span = next(record for record in records if record["name"] == "tool.call")
    assert tool_span["attributes"]["agenttrust.tool.error"] == "the host trace is full"  # type: ignore[index]


def test_a_live_call_of_an_undeclared_or_disallowed_tool_does_not_execute() -> None:
    spans, _records = _spans()
    limited = ToolDeclaration.model_validate(
        {"name": "lookup_order", "risk": "low", "allowed_modes": ["mock"]}
    )
    broker = ToolBroker(mode=ToolMode.LIVE, declarations=(limited,))
    missing = broker.request(ToolRequestMessage(id="t1", tool="other", args={}), spans)
    refused = broker.request(ToolRequestMessage(id="t2", tool="lookup_order", args={}), spans)
    assert missing.action == "answer"
    assert "not declared" in (missing.error or "")
    assert refused.action == "answer"
    assert "may not run" in (refused.error or "")
    broker.abandon(spans)


def test_a_tool_env_name_is_an_uppercase_identifier() -> None:
    declared = ToolDeclaration.model_validate(
        {"name": "lookup_order", "risk": "low", "env": ["ORDERS_TOKEN"]}
    )
    assert declared.env == ("ORDERS_TOKEN",)
    for name in (
        "orders",
        "PATH",
        "HTTP_PROXY",
        "http_proxy",
        "NO_PROXY",
        "DOCKER_HOST",
        "AGENTTRUST_X",
    ):
        with pytest.raises(ValueError, match="environment variable"):
            ToolDeclaration.model_validate({"name": "lookup_order", "risk": "low", "env": [name]})
    with pytest.raises(ValueError, match="listed more than once"):
        ToolDeclaration.model_validate(
            {"name": "lookup_order", "risk": "low", "env": ["ORDERS_TOKEN", "ORDERS_TOKEN"]}
        )


class _Seeing:
    def __init__(self) -> None:
        self.calls: list[ToolCallInfo] = []

    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        self.calls.append(call)
        return GuardDecision()

    def after_call(self, call: ToolCallInfo, result: object, error: str | None) -> GuardDecision:
        self.calls.append(call)
        return GuardDecision()


@pytest.mark.parametrize(("mode", "after_calls"), [(ToolMode.MOCK, 1), (ToolMode.LIVE, 2)])
def test_guards_see_the_user_and_the_model_usage_of_the_moment(
    mode: ToolMode, after_calls: int
) -> None:
    # A mock answers at once, so both phases see one moment. A live call is checked
    # again when the runner brings the result back, after more model calls may have run.
    spans, _records = _spans()
    usage = iter([ModelUsage(calls=1, tokens=3), ModelUsage(calls=2, tokens=7)])
    seeing = _Seeing()
    broker = ToolBroker(
        mode=mode,
        declarations=(_declaration(),),
        mocks={"lookup_order": [MockRule.model_validate({"return": {"id": "1"}})]},
        guards=(seeing,),
        user={"role": "agent"},
        model_usage=lambda: next(usage),
    )
    reply = broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    if mode is ToolMode.LIVE:
        broker.complete("t1", {"id": "1"}, None, spans)
    before, after = seeing.calls
    assert before.user == after.user == {"role": "agent"}
    assert (before.model.calls, after.model.calls) == (1, after_calls)
    assert reply.action == ("execute" if mode is ToolMode.LIVE else "answer")


def test_without_usage_the_guards_see_no_model_calls() -> None:
    spans, _records = _spans()
    seeing = _Seeing()
    broker = ToolBroker(
        mode=ToolMode.MOCK,
        declarations=(_declaration(),),
        mocks={"lookup_order": [MockRule.model_validate({"return": {"id": "1"}})]},
        guards=(seeing,),
    )
    broker.request(ToolRequestMessage(id="t1", tool="lookup_order", args={}), spans)
    assert seeing.calls[0].model == ModelUsage()
    assert seeing.calls[0].user == {}


def test_a_refused_call_is_kept_in_the_history_as_refused() -> None:
    spans, _records = _spans()
    broker = ToolBroker(mode=ToolMode.MOCK, declarations=(_declaration(),))
    broker.request(ToolRequestMessage(id="t1", tool="other", args={}), spans)
    (record,) = broker.history
    assert record.refused
    assert not record.blocked


class _Redacts:
    """Rewrites every string of the answer to its upper case, like a redact policy."""

    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        return GuardDecision()

    def after_call(self, call: ToolCallInfo, result: object, error: str | None) -> GuardDecision:
        assert isinstance(result, dict)
        rewritten = {key: str(value).upper() for key, value in result.items()}
        return GuardDecision(
            policy_id="masked",
            reason="masked",
            checks=({"agenttrust.policy.id": "masked"},),
            redacted=True,
            replacement=rewritten,
        )


class _Records:
    def __init__(self) -> None:
        self.seen: list[object] = []

    def before_call(self, call: ToolCallInfo) -> GuardDecision:
        return GuardDecision()

    def after_call(self, call: ToolCallInfo, result: object, error: str | None) -> GuardDecision:
        self.seen.append(result)
        return GuardDecision()


def _answer(broker: ToolBroker, spans: HostSpans) -> object:
    asked = ToolRequestMessage(id="t1", tool="lookup_order", args={"order_id": "1001"})
    reply = broker.request(asked, spans)
    if reply.action == "execute":
        reply = broker.complete("t1", {"name": "ada"}, None, spans)
    assert reply.action == "answer"
    return reply.value


@pytest.mark.parametrize("mode", sorted(SUPPORTED_MODES))
def test_a_redacting_guard_rewrites_what_the_agent_and_the_span_see(mode: ToolMode) -> None:
    spans, records = _spans()
    later = _Records()
    broker = ToolBroker(
        mode=mode,
        declarations=(_declaration(),),
        mocks={"lookup_order": [MockRule.model_validate({"return": {"name": "ada"}})]},
        cassette=_cassette({"name": "ada"}),
        guards=(_Redacts(), later),
    )
    assert _answer(broker, spans) == {"name": "ADA"}
    assert later.seen == [{"name": "ADA"}]  # the next guard decides on the rewritten answer
    assert broker.history[0].result == {"name": "ADA"}
    (call,) = [record for record in records if record["name"] == "tool.call"]
    attributes = cast(dict[str, object], call["attributes"])
    assert attributes["agenttrust.tool.result"] == {"name": "ADA"}
    assert attributes["agenttrust.guard.redacted"] is True
    (decision,) = [record for record in records if record["name"] == "guard.decision"]
    assert (
        cast(dict[str, object], decision["attributes"]).items()
        >= {
            "agenttrust.guard.action": "redact",
            "agenttrust.guard.reason": "masked",
            "agenttrust.guard.phase": "after",
            "agenttrust.policy.id": "masked",
        }.items()
    )


def test_a_redaction_without_a_reason_or_policy_still_says_what_happened() -> None:
    class Bare:
        def before_call(self, call: ToolCallInfo) -> GuardDecision:
            return GuardDecision()

        def after_call(
            self, call: ToolCallInfo, result: object, error: str | None
        ) -> GuardDecision:
            return GuardDecision(redacted=True, replacement=None)

    spans, records = _spans()
    broker = ToolBroker(
        mode=ToolMode.MOCK,
        declarations=(_declaration(),),
        mocks={"lookup_order": [MockRule.model_validate({"return": {"name": "ada"}})]},
        guards=(Bare(),),
    )
    assert _answer(broker, spans) is None
    (decision,) = [record for record in records if record["name"] == "guard.decision"]
    attributes = cast(dict[str, object], decision["attributes"])
    assert (
        attributes.items()
        >= {
            "agenttrust.guard.action": "redact",
            "agenttrust.guard.reason": "the result was redacted",
            "agenttrust.guard.phase": "after",
        }.items()
    )
    assert "agenttrust.policy.id" not in attributes


@pytest.mark.parametrize("mode", sorted(SUPPORTED_MODES))
def test_an_after_block_withholds_the_answer_in_every_mode(mode: ToolMode) -> None:
    spans, _records = _spans()
    broker = ToolBroker(
        mode=mode,
        declarations=(_declaration(),),
        mocks={"lookup_order": [MockRule.model_validate({"return": {"name": "ada"}})]},
        cassette=_cassette({"name": "ada"}),
        guards=(_After(),),
    )
    asked = ToolRequestMessage(id="t1", tool="lookup_order", args={"order_id": "1001"})
    reply = broker.request(asked, spans)
    if reply.action == "execute":
        reply = broker.complete("t1", {"name": "ada"}, None, spans)
    assert reply.action == "block"
    assert reply.value is None
    assert broker.history[0].blocked
