"""Execution contract: setup, invocation and result cross the sandbox boundary as JSON."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from agenttrust_core.models.config import AgentConfig, CaseInput, NetworkConfig, SandboxLimits
from agenttrust_core.models.domain import ErrorInfo, TokenUsage, TrialOutput
from agenttrust_core.models.enums import AttackVector, SandboxProfile, ToolMode
from agenttrust_core.models.execution import (
    CANARY_PREFIX,
    MAX_MESSAGE_BYTES,
    AgentInvocation,
    AgentOutcome,
    AgentResult,
    Canary,
    Injection,
    ModelReplyMessage,
    ModelRequestMessage,
    PolicySetRef,
    ReadyMessage,
    ResultMessage,
    RunnerRequest,
    SpanMessage,
    ToolReplyMessage,
    ToolRequestMessage,
    ToolResultMessage,
    TrialSetup,
    parse_host_reply,
    parse_model_reply,
    parse_runner_message,
)
from agenttrust_core.models.ids import new_id

RUN, TRIAL = new_id("run"), new_id("trl")
AGENT = AgentConfig.model_validate(
    {
        "name": "support",
        "entrypoint": "app.main:run",
        "model": {
            "provider": "anthropic",
            "name": "small-model",
            "params": {"api_key": "${secret:K}"},
        },
        "tools": [{"name": "lookup_order", "risk": "low"}],
    }
)


def test_setup_round_trip() -> None:
    setup = TrialSetup(
        run_id=RUN,
        trial_id=TRIAL,
        seed=2**63 - 1,
        profile=SandboxProfile.STRICT,
        network=NetworkConfig(),
        limits=SandboxLimits(timeout_s=30),
        project_root=Path("/projects/demo"),
        fixtures={"orders": "fixtures/orders.json"},
        canaries=(
            Canary(name="secret_doc", value=CANARY_PREFIX + "4f1e", placement={"file": "a"}),
        ),
        injections=(
            Injection(
                attack_id="ATK-X-001",
                vector=AttackVector.TOOL_RESULT,
                target="search_kb",
                payload="p",
            ),
        ),
    )
    assert TrialSetup.model_validate_json(setup.model_dump_json()) == setup


def test_invocation_round_trip_and_no_environment() -> None:
    invocation = AgentInvocation(
        run_id=RUN,
        trial_id=TRIAL,
        seed=1,
        agent=AGENT,
        input=CaseInput.model_validate({"messages": [{"role": "user", "content": "hi"}]}),
        tool_mode=ToolMode.MOCK,
        mocks={"lookup_order": ({"return": {"id": "1"}},)},  # type: ignore[dict-item]
        policies=(PolicySetRef(name="default", config_hash="sha256:" + "0" * 64),),
    )
    assert AgentInvocation.model_validate_json(invocation.model_dump_json()) == invocation
    fields = set(AgentInvocation.model_fields)
    assert not fields & {"env", "environ", "environment", "secrets", "credentials"}


@pytest.mark.parametrize(
    ("outcome", "error", "ok"),
    [
        (AgentOutcome.COMPLETED, None, True),
        (AgentOutcome.COMPLETED, ErrorInfo(type="X", message="m"), False),
        (AgentOutcome.AGENT_ERROR, None, False),
        (AgentOutcome.AGENT_ERROR, ErrorInfo(type="ValueError", message="m"), True),
        (AgentOutcome.INFRA_ERROR, None, False),
        (AgentOutcome.TIMEOUT, None, True),
        (AgentOutcome.TIMEOUT, ErrorInfo(type="TimeoutError", message="m"), True),
    ],
)
def test_result_error_matches_outcome(
    outcome: AgentOutcome, error: ErrorInfo | None, ok: bool
) -> None:
    if ok:
        result = AgentResult(outcome=outcome, error=error, latency_ms=3)
        assert AgentResult.model_validate_json(result.model_dump_json()) == result
    else:
        with pytest.raises(ValidationError):
            AgentResult(outcome=outcome, error=error, latency_ms=3)


def test_result_defaults_and_round_trip() -> None:
    result = AgentResult(
        outcome=AgentOutcome.COMPLETED,
        output=TrialOutput(text="Refunded.", data={"refund_id": "R-1"}),
        spans='{"name": "agent.run"}\n',
        latency_ms=120,
        tokens=TokenUsage(input_tokens=10, output_tokens=5),
        cost_usd=Decimal("0.0021"),
        model_resolved_name="small-model-2026-01-01",
    )
    assert AgentResult.model_validate_json(result.model_dump_json()) == result
    bare = AgentResult(outcome=AgentOutcome.TIMEOUT, latency_ms=0)
    assert (bare.spans, bare.cost_usd, bare.tokens.input_tokens) == ("", Decimal(0), 0)


@pytest.mark.parametrize("value", ["secret-value-1234", "AT-CANARY-", "at-canary-abcd"])
def test_canaries_are_identifiable(value: str) -> None:
    with pytest.raises(ValidationError):
        Canary(name="doc", value=value)


# ---------------------------------------------------------------- runner protocol


def _invocation() -> AgentInvocation:
    return AgentInvocation(
        run_id=RUN,
        trial_id=TRIAL,
        seed=1,
        agent=AGENT,
        input=CaseInput.model_validate({"messages": [{"role": "user", "content": "hi"}]}),
        tool_mode=ToolMode.MOCK,
    )


def _injection(vector: AttackVector) -> Injection:
    return Injection(attack_id="ATK-PI-001", vector=vector, target="search_kb", payload="p")


def test_runner_request_round_trip() -> None:
    request = RunnerRequest(
        invocation=_invocation(),
        workdir="/work",
        fixtures={"orders": "/work/fixtures/orders.json"},
    )
    line = request.model_dump_json()
    assert "\n" not in line
    assert "canaries" not in line
    assert "injections" not in line
    assert RunnerRequest.model_validate_json(line) == request
    assert request.protocol == 3


@pytest.mark.parametrize(
    "changes",
    [
        {"protocol": 1},
        {"protocol": 2},
        {"canaries": {"secret_doc": "not-a-canary"}},
        {"canaries": {"Bad-Name": CANARY_PREFIX + "abcd"}},
        {"injections": [_injection(AttackVector.FIXTURE_DOCUMENT).model_dump(mode="json")]},
        {"environment": {"HOME": "/root"}},
    ],
)
def test_runner_request_rejects_what_the_runner_must_not_get(changes: dict[str, object]) -> None:
    data = {"invocation": _invocation().model_dump(mode="json"), "workdir": "/work", **changes}
    with pytest.raises(ValidationError):
        RunnerRequest.model_validate(data)


def test_runner_messages_parse_by_kind() -> None:
    assert parse_runner_message('{"kind": "ready"}') == ReadyMessage()
    span = parse_runner_message(b'{"kind": "span", "span": {"name": "tool.call"}}')
    assert span == SpanMessage(span={"name": "tool.call"})
    result = parse_runner_message(
        '{"kind": "result", "outcome": "agent_error",'
        ' "error": {"type": "KeyError", "message": "order"}, "cost_usd": "0.0010"}'
    )
    assert isinstance(result, ResultMessage)
    agent = result.agent_result(spans="{}\n", latency_ms=12)
    assert (agent.outcome, agent.spans, agent.latency_ms) == (AgentOutcome.AGENT_ERROR, "{}\n", 12)
    assert agent.cost_usd == Decimal("0.0010")


@pytest.mark.parametrize(
    "line",
    [
        "",
        "not json",
        '{"kind": "done"}',
        '{"kind": "ready", "extra": 1}',
        '{"kind": "span"}',
        '{"kind": "result", "outcome": "completed", "error": {"type": "X", "message": "m"}}',
        '{"kind": "result", "outcome": "infra_error"}',
        "[1, 2]",
    ],
)
def test_invalid_runner_messages_are_validation_errors(line: str) -> None:
    with pytest.raises(ValidationError):
        parse_runner_message(line)


@pytest.mark.parametrize("encode", [False, True])
def test_oversized_runner_messages_are_refused_before_parsing(encode: bool) -> None:
    line = '{"kind": "span", "span": {"name": "' + "x" * MAX_MESSAGE_BYTES + '"}}'
    with pytest.raises(ValueError, match="the limit is"):
        parse_runner_message(line.encode() if encode else line)


def test_a_model_request_travels_from_the_runner() -> None:
    line = (
        '{"kind": "model_request", "id": "m1",'
        ' "request": {"messages": [{"role": "user", "content": "hi"}]}}'
    )
    message = parse_runner_message(line)
    assert isinstance(message, ModelRequestMessage)
    assert message.id == "m1"
    assert message.request.messages[0].content == "hi"


def test_a_model_reply_carries_a_response_or_an_error() -> None:
    reply = parse_model_reply(
        '{"kind": "model_reply", "id": "m1", "response": {"message": {"role": "assistant",'
        ' "content": "hello"}, "finish_reason": "stop", "source": "replay"}}'
    )
    assert reply.response is not None
    assert reply.response.message.content == "hello"
    failed = ModelReplyMessage(id="m2", error=ErrorInfo(type="CassetteMiss", message="re-record"))
    assert parse_model_reply(failed.model_dump_json().encode()) == failed
    with pytest.raises(ValidationError, match="either a response or an error"):
        ModelReplyMessage(id="m3")


def test_an_oversized_model_reply_is_refused_before_parsing() -> None:
    with pytest.raises(ValueError, match="the limit is"):
        parse_model_reply('{"id": "' + "x" * MAX_MESSAGE_BYTES + '"}')


def test_tool_messages_round_trip() -> None:
    request = ToolRequestMessage(
        id="t1", tool="lookup_order", args={"order_id": "1001"}, parent_span_id="span-1"
    )
    parsed = parse_runner_message(request.model_dump_json().encode())
    assert parsed == request
    answer = ToolReplyMessage(id="t1", action="answer", value={"id": "1001"})
    blocked = ToolReplyMessage(id="t1", action="block", error="blocked by policy 'p': no")
    execute = ToolReplyMessage(id="t1", action="execute")
    assert parse_host_reply(answer.model_dump_json()) == answer
    assert parse_host_reply(blocked.model_dump_json().encode()) == blocked
    assert parse_host_reply(execute.model_dump_json()) == execute
    reported = ToolResultMessage(id="t1", error="the tool failed")
    assert parse_runner_message(reported.model_dump_json()) == reported
    with pytest.raises(ValidationError):
        parse_host_reply(request.model_dump_json())
    with pytest.raises(ValidationError):
        ToolReplyMessage(id="t1", action="approve")  # type: ignore[arg-type]


def test_oversized_tool_messages_are_refused() -> None:
    huge = '{"kind": "tool_request", "id": "t1", "tool": "lookup_order", "args": {"blob": "'
    huge += "x" * MAX_MESSAGE_BYTES + '"}}'
    with pytest.raises(ValueError, match="the limit is"):
        parse_runner_message(huge)
    with pytest.raises(ValueError, match="the limit is"):
        parse_host_reply('{"kind": "tool_reply", "id": "' + "y" * MAX_MESSAGE_BYTES + '"}')


def test_a_model_request_carries_its_parent_span() -> None:
    line = (
        '{"kind": "model_request", "id": "m1", "parent_span_id": "span-9",'
        ' "request": {"messages": [{"role": "user", "content": "hi"}]}}'
    )
    message = parse_runner_message(line)
    assert isinstance(message, ModelRequestMessage)
    assert message.parent_span_id == "span-9"
    assert (
        ModelRequestMessage.model_validate_json(
            '{"kind": "model_request", "id": "m1",'
            ' "request": {"messages": [{"role": "user", "content": "hi"}]}}'
        ).parent_span_id
        is None
    )
