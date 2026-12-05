"""The host tool broker: guards, mocks, canaries and the security spans."""

from __future__ import annotations

import pytest

from agenttrust_core.guards import GuardAction, GuardDecision, ToolCallInfo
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


def test_a_mode_other_than_mock_is_refused() -> None:
    with pytest.raises(ValueError, match="not available yet"):
        ToolBroker(mode=ToolMode.LIVE)
