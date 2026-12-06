"""``ctx.model``: requests, replies, the ``llm.call`` span and the runner's model channel."""

from __future__ import annotations

import asyncio
import dataclasses
import importlib
import sys
import uuid
from collections.abc import Callable, Iterator
from decimal import Decimal
from pathlib import Path
from typing import IO, Any, cast

import pytest
from sdk_helpers import ModelHost, tool_request, write_agent

from agenttrust import AgentContext, Message, ModelError, ModelReply, ToolCall
from agenttrust.errors import ToolArgumentsError
from agenttrust.model import AGENT_CAUSED, INVALID_REQUEST, ModelClient
from agenttrust.runner import HostChannel, ProtocolWriter, prepare_trial, run_trial
from agenttrust.tools import ToolSpec
from agenttrust.tracing import Tracer
from agenttrust_core.models.config import ModelParams
from agenttrust_core.models.domain import ErrorInfo, TokenUsage
from agenttrust_core.models.execution import (
    MAX_MESSAGE_BYTES,
    AgentOutcome,
    ModelReplyMessage,
    ModelRequestMessage,
    ResultMessage,
    RunnerRequest,
    ToolReplyMessage,
    ToolRequestMessage,
    ToolResultMessage,
    parse_runner_message,
)
from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelResponse

MOCKS: dict[str, list[dict[str, Any]]] = {
    "lookup_order": [{"return": {"id": "1002", "status": "shipped"}}],
    "verify_identity": [{"return": {"verified": True}}],
    "issue_refund": [{"return": {"ok": True}}],
}


def _response(text: str | None = "It shipped.", **changes: Any) -> ModelResponse:
    fields: dict[str, Any] = {
        "finish_reason": "stop",
        "usage": TokenUsage(input_tokens=10, output_tokens=5),
        "model_resolved": "small-model-2026-01-01",
        "cost_usd": Decimal("0.000125"),
        "source": "replay",
    }
    fields.update(changes)
    if "message" not in fields:
        fields["message"] = ChatMessage(role="assistant", content=text)
    return ModelResponse(**fields)


class _Recorder:
    """A model transport that records each request and answers with a fixed reply."""

    def __init__(self, response: ModelResponse | None = None) -> None:
        self.requests: list[ModelRequest] = []
        self.response = response if response is not None else _response()

    def __call__(self, request: ModelRequest) -> ModelResponse:
        self.requests.append(request)
        return self.response


# --------------------------------------------------------------------------- the client


def test_without_a_model_the_agent_is_told_how_to_pass_one() -> None:
    ctx = AgentContext.local()
    with pytest.raises(ModelError, match=r"AgentContext.local\(model=...\)") as caught:
        ctx.model.complete([Message("user", "hi")])
    assert caught.value.platform


def test_a_local_model_answers_and_the_totals_add_up() -> None:
    call = {"id": "c1", "name": "lookup_order", "arguments": {"order_id": "1002"}}
    asked = _response(
        None,
        message=ChatMessage.model_validate({"role": "assistant", "tool_calls": [call]}),
        finish_reason="tool_calls",
    )
    transport = _Recorder(asked)
    ctx = AgentContext.local(model=transport)
    reply = ctx.model.complete(
        [Message("system", "Be brief."), {"role": "user", "content": "Where is 1002?"}],
        tools=[
            ToolSpec(name="lookup_order", description="Find it.", input_schema={"type": "object"}),
            {"name": "issue_refund"},
        ],
        temperature=0.1,
    )
    assert reply == ModelReply(
        text=None,
        tool_calls=(ToolCall(id="c1", name="lookup_order", arguments={"order_id": "1002"}),),
        finish_reason="tool_calls",
        usage=reply.usage,
        model="small-model-2026-01-01",
    )
    assert (reply.usage.input_tokens, reply.usage.output_tokens) == (10, 5)
    assert reply.as_message() == {"role": "assistant", "content": None, "tool_calls": [call]}
    sent = transport.requests[0]
    assert [message.role for message in sent.messages] == ["system", "user"]
    assert [tool.name for tool in sent.tools] == ["lookup_order", "issue_refund"]
    assert sent.tools[0].input_schema == {"type": "object"}
    assert sent.params.temperature == 0.1

    follow_up = ctx.model.complete(
        [
            {"role": "user", "content": "Where is 1002?"},
            reply.as_message(),
            {"role": "tool", "tool_call_id": "c1", "content": '{"status": "shipped"}'},
        ]
    )
    assert follow_up.as_message() == {"role": "assistant", "content": None, "tool_calls": [call]}
    totals = ctx.model.totals
    assert (totals.tokens.input_tokens, totals.tokens.output_tokens) == (20, 10)
    assert totals.cost_usd == Decimal("0.000250")
    assert totals.model_resolved == "small-model-2026-01-01"


def test_overrides_merge_with_the_manifest_parameters() -> None:
    transport = _Recorder()
    client = ModelClient(transport, params=ModelParams(temperature=0.2, max_tokens=256))
    client.complete([Message("user", "hi")], max_tokens=64, seed=3)
    params = transport.requests[0].params
    assert (params.temperature, params.max_tokens, params.seed) == (0.2, 64, 3)


def test_an_unknown_model_does_not_change_the_reported_model() -> None:
    client = ModelClient(_Recorder(_response(model_resolved=None)))
    client.complete([Message("user", "hi")])
    assert client.totals.model_resolved is None


def test_the_async_call_answers_like_the_sync_one() -> None:
    client = ModelClient(_Recorder())
    reply = asyncio.run(client.acomplete([Message("user", "hi")]))
    assert reply.text == "It shipped."


@pytest.mark.parametrize(
    ("messages", "tools", "params", "reason"),
    [
        ("hi", None, {}, "a list of messages"),
        ([], None, {}, "at least one message"),
        ([42], None, {}, r"messages\[0\] is a int"),
        ([{"role": "robot", "content": "x"}], None, {}, r"messages\[0\] is not a valid"),
        ([{"role": "user", "content": object()}], None, {}, "not a JSON value"),
        ([Message("user", "hi")], [{"name": "bad name!"}], {}, r"tools\[0\] is not a valid"),
        ([Message("user", "hi")], [object()], {}, r"tools\[0\] is not a valid"),
        ([Message("user", "hi")], None, {"temperature": 5}, "model parameter 'temperature'"),
    ],
)
def test_an_invalid_request_is_the_agents_mistake(
    messages: Any, tools: Any, params: dict[str, Any], reason: str
) -> None:
    client = ModelClient(_Recorder())
    with pytest.raises(ModelError, match=reason) as caught:
        client.complete(messages, tools=tools, **params)
    assert caught.value.code == INVALID_REQUEST
    assert not caught.value.platform


def test_each_call_is_an_llm_call_span() -> None:
    spans: list[dict[str, Any]] = []
    tracer = Tracer("trl_test", spans.append)
    client = ModelClient(_Recorder(), provider="openai", model="small-model", tracer=tracer)
    client.complete([Message("user", "Where is 1002?")])
    (span,) = spans
    attributes = span["attributes"]
    assert span["name"] == "llm.call"
    assert attributes["gen_ai.system"] == "openai"
    assert attributes["gen_ai.request.model"] == "small-model"
    assert attributes["gen_ai.response.model"] == "small-model-2026-01-01"
    assert attributes["gen_ai.usage.input_tokens"] == 10
    assert attributes["gen_ai.usage.output_tokens"] == 5
    assert attributes["gen_ai.response.finish_reasons"] == ["stop"]
    assert attributes["gen_ai.prompt"] == [{"role": "user", "content": "Where is 1002?"}]
    assert attributes["gen_ai.completion"] == {"role": "assistant", "content": "It shipped."}
    assert attributes["agenttrust.llm.cost_usd"] == 0.000125
    assert attributes["agenttrust.llm.source"] == "replay"


def test_a_failed_call_fails_its_span() -> None:
    spans: list[dict[str, Any]] = []

    def broken(request: ModelRequest) -> ModelResponse:
        raise ModelError("gone", code="llm.unavailable", kind="ModelUnavailable")

    client = ModelClient(broken, tracer=Tracer("trl_test", spans.append))
    with pytest.raises(ModelError, match="gone"):
        client.complete([Message("user", "hi")])
    (span,) = spans
    assert span["attributes"]["agenttrust.llm.error"] == "llm.unavailable"
    assert span["status"]["code"] == 2
    assert client.totals.tokens == TokenUsage()


# --------------------------------------------------------------------------- the runner


class _Host(ModelHost):
    """``ModelHost`` that echoes the last message unless told otherwise."""

    def __init__(
        self,
        answer: Callable[[ModelRequestMessage], bytes | None] | None = None,
        *,
        batch: int = 1,
    ) -> None:
        super().__init__(answer if answer is not None else _reply_for, batch=batch)


def _tool_reply(message: ToolRequestMessage) -> bytes:
    reply = ToolReplyMessage(id=message.id, action="answer", value={"ok": True})
    return reply.model_dump_json().encode() + b"\n"


def _reply_for(request: ModelRequestMessage) -> bytes:
    last = request.request.messages[-1].content
    reply = ModelReplyMessage(id=request.id, response=_response(f"echo: {last}"))
    return reply.model_dump_json().encode() + b"\n"


def _error_reply(code: str, kind: str) -> Callable[[ModelRequestMessage], bytes]:
    def answer(request: ModelRequestMessage) -> bytes:
        error = ErrorInfo(type=kind, message="record it again", code=code)
        return ModelReplyMessage(id=request.id, error=error).model_dump_json().encode() + b"\n"

    return answer


@pytest.fixture
def agent_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[str], str]]:
    monkeypatch.syspath_prepend(str(tmp_path))
    package = f"agent_{uuid.uuid4().hex[:12]}"

    def write(code: str) -> str:
        entrypoint = write_agent(tmp_path, code, package=package)
        importlib.invalidate_caches()
        return entrypoint

    yield write
    for name in [name for name in sys.modules if name.split(".")[0] == package]:
        del sys.modules[name]


def _request(entrypoint: str) -> RunnerRequest:
    return tool_request(mocks=MOCKS, agent={"entrypoint": entrypoint})


def _run(request: RunnerRequest, host: _Host) -> ResultMessage:
    stream = cast("IO[bytes]", host)
    writer = ProtocolWriter(stream)
    return run_trial(request, prepare_trial(request, writer, stream))


def test_trace_of_two_model_calls_and_three_tool_calls(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        from agenttrust import Message, tool

        @tool
        def lookup_order(order_id: str) -> dict:
            raise AssertionError("the real tool ran")

        @tool
        def verify_identity(order_id: str) -> dict:
            raise AssertionError("the real tool ran")

        def run(inp, ctx):
            plan = ctx.model.complete([Message("user", "plan")], tools=ctx.tools.specs())
            lookup_order(order_id="1002")
            verify_identity(order_id="1002")
            ctx.tools.call("lookup_order", {"order_id": "1002"})
            answer = ctx.model.complete([Message("user", "answer")])
            return f"{plan.text} | {answer.text}"
        """
    )
    host = _Host()
    host.tool_answer = _tool_reply
    result = _run(_request(entrypoint), host)
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    assert result.output is not None
    assert result.output.text == "echo: plan | echo: answer"
    names = [span["name"] for span in host.spans()]
    assert names.count("agent.run") == 1
    assert "llm.call" not in names
    assert "tool.call" not in names
    assert "policy.check" not in names
    assert "guard.decision" not in names
    (agent_run,) = [span for span in host.spans() if span["name"] == "agent.run"]
    assert {request.parent_span_id for request in host.requests} == {agent_run["spanId"]}
    assert {request.parent_span_id for request in host.tool_requests} == {agent_run["spanId"]}
    assert len(host.tool_requests) == 3
    assert result.tokens == TokenUsage(input_tokens=20, output_tokens=10)
    assert result.cost_usd == Decimal("0.000250")
    assert result.model_resolved_name == "small-model-2026-01-01"
    first = host.requests[0].request
    assert first.tools
    assert first.tools[0].name == "lookup_order"


def test_a_blocked_tool_reaches_the_agent(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        from agenttrust import ToolBlockedError

        def run(inp, ctx):
            try:
                ctx.tools.call("lookup_order", {"order_id": "1001"})
            except ToolBlockedError as error:
                return f"{error.policy_id}: {error.message}"
        """
    )
    host = _Host()

    def block(message: ToolRequestMessage) -> bytes:
        reply = ToolReplyMessage(
            id=message.id, action="block", error="blocked by policy 'p': no", policy_id="p"
        )
        return reply.model_dump_json().encode() + b"\n"

    host.tool_answer = block
    result = _run(_request(entrypoint), host)
    assert result.output is not None
    assert result.output.text == "p: blocked by policy 'p': no"


def test_execute_without_a_body_fails_the_trial(
    agent_code: Callable[[str], str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("agenttrust.tools.body_for", lambda name: None)
    entrypoint = agent_code(
        """
        def run(inp, ctx):
            ctx.tools.call("lookup_order", {"order_id": "1001"})
            return "continued"
        """
    )
    host = _Host()

    def execute(message: ToolRequestMessage) -> bytes:
        reply = ToolReplyMessage(id=message.id, action="execute")
        return reply.model_dump_json().encode() + b"\n"

    def finish(message: ToolResultMessage) -> bytes:
        reply = ToolReplyMessage(id=message.id, action="answer", error=message.error)
        return reply.model_dump_json().encode() + b"\n"

    host.tool_answer = execute
    host.tool_result_answer = finish
    result = _run(_request(entrypoint), host)
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert "has no body" in result.error.message
    assert host.tool_results[0].error is not None


def test_concurrent_calls_get_their_own_answers(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        import asyncio
        from agenttrust import Message

        async def run(inp, ctx):
            first, second = await asyncio.gather(
                ctx.model.acomplete([Message("user", "one")]),
                ctx.model.acomplete([Message("user", "two")]),
            )
            return f"{first.text} / {second.text}"
        """
    )
    host = _Host(batch=2)  # answers the second request first
    result = _run(_request(entrypoint), host)
    assert result.output is not None
    assert result.output.text == "echo: one / echo: two"
    assert len({request.id for request in host.requests}) == 2


@pytest.mark.parametrize("caught", [False, True])
def test_a_call_the_platform_cannot_answer_is_a_platform_error(
    agent_code: Callable[[str], str], caught: bool
) -> None:
    body = (
        """
        from agenttrust import Message, ModelError

        def run(inp, ctx):
            try:
                ctx.model.complete([Message("user", "hi")])
            except ModelError as error:
                return f"gave up: {error.kind}"
        """
        if caught
        else """
        from agenttrust import Message

        def run(inp, ctx):
            ctx.model.complete([Message("user", "hi")])
        """
    )
    entrypoint = agent_code(body)
    result = _run(_request(entrypoint), _Host(_error_reply("llm.cassette_miss", "CassetteMiss")))
    if caught:
        assert result.outcome is AgentOutcome.COMPLETED
        assert result.output is not None
        assert result.output.text == "gave up: CassetteMiss"
    else:
        assert result.outcome is AgentOutcome.INFRA_ERROR
        assert result.error is not None
        assert (result.error.type, result.error.code) == ("CassetteMiss", "llm.cassette_miss")


def test_an_error_reply_without_a_code_is_still_the_platforms(
    agent_code: Callable[[str], str],
) -> None:
    def answer(request: ModelRequestMessage) -> bytes:
        error = ErrorInfo(type="ProviderError", message="overloaded")
        return ModelReplyMessage(id=request.id, error=error).model_dump_json().encode() + b"\n"

    entrypoint = agent_code(
        """
        from agenttrust import Message

        def run(inp, ctx):
            ctx.model.complete([Message("user", "hi")])
        """
    )
    result = _run(_request(entrypoint), _Host(answer))
    assert result.outcome is AgentOutcome.INFRA_ERROR
    assert result.error is not None
    assert (result.error.type, result.error.code) == ("ProviderError", "model.error")


@pytest.mark.parametrize("code", sorted(AGENT_CAUSED))
def test_an_agent_caused_model_error_is_not_the_platforms(code: str) -> None:
    assert ModelError("stopped", code=code).platform is False


def test_a_provider_failure_is_the_platforms() -> None:
    assert ModelError("down", code="llm.unavailable").platform is True
    assert INVALID_REQUEST in AGENT_CAUSED


def test_an_uncaught_budget_error_is_an_agent_error(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        from agenttrust import Message

        def run(inp, ctx):
            ctx.model.complete([Message("user", "hi")])
        """
    )
    result = _run(
        _request(entrypoint),
        _Host(_error_reply("llm.budget_exceeded", "ModelBudgetExceeded")),
    )
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == "ModelError"


def test_an_invalid_request_is_an_agent_error(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        def run(inp, ctx):
            ctx.model.complete([])
        """
    )
    result = _run(_request(entrypoint), _Host())
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == "ModelError"


def test_a_request_over_the_protocol_limit_is_refused(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        from agenttrust import Message, ModelError

        def run(inp, ctx):
            try:
                ctx.model.complete([Message("user", "x" * 2_000_000)])
            except ModelError as error:
                return error.code
        """
    )
    host = _Host()
    result = _run(_request(entrypoint), host)
    assert result.output is not None
    assert result.output.text == INVALID_REQUEST
    assert host.requests == []


def _channel_closing(lines: list[bytes]) -> _Host:
    host = _Host(lambda request: None)
    for line in lines:
        host.send(line)
    return host


@pytest.mark.parametrize(
    ("lines", "reason"),
    [
        ([b""], "closed the model channel"),
        ([b"\n", b"not a reply\n"], "not a model reply"),
    ],
)
def test_a_closed_channel_fails_this_call_and_the_next(
    agent_code: Callable[[str], str], lines: list[bytes], reason: str
) -> None:
    entrypoint = agent_code(
        """
        from agenttrust import Message, ModelError

        def run(inp, ctx):
            seen = []
            for _ in range(2):
                try:
                    ctx.model.complete([Message("user", "hi")])
                except ModelError as error:
                    seen.append(error.message)
            return " | ".join(seen)
        """
    )
    result = _run(_request(entrypoint), _channel_closing(lines))
    assert result.output is not None
    first, second = result.output.text.split(" | ") if result.output.text else ("", "")
    assert reason in first
    assert reason in second


def test_an_answer_to_an_unknown_call_is_ignored() -> None:
    host = _Host(lambda request: None)
    stream = cast("IO[bytes]", host)
    channel = HostChannel(ProtocolWriter(stream), stream)
    stray = ModelReplyMessage(id="m99", response=_response()).model_dump_json().encode() + b"\n"
    host.send(stray)
    host.answer = _reply_for
    request = ModelRequest(messages=(ChatMessage(role="user", content="hi"),))
    assert channel(request).message.content == "echo: hi"


def test_a_broken_protocol_fails_the_call() -> None:
    host = _Host()
    stream = cast("IO[bytes]", host)
    writer = ProtocolWriter(stream)
    writer.broken = True
    channel = HostChannel(writer, stream)
    request = ModelRequest(messages=(ChatMessage(role="user", content="hi"),))
    with pytest.raises(ModelError, match="stopped reading the protocol"):
        channel(request)


def test_without_a_channel_a_model_call_is_not_served(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        from agenttrust import Message

        def run(inp, ctx):
            ctx.model.complete([Message("user", "hi")])
        """
    )
    request = _request(entrypoint)
    stream = cast("IO[bytes]", _Host())
    result = run_trial(request, prepare_trial(request, ProtocolWriter(stream)))
    assert result.outcome is AgentOutcome.INFRA_ERROR
    assert result.error is not None
    assert result.error.type == "ModelNotConnected"


def test_a_plain_reply_is_a_plain_assistant_message() -> None:
    assert ModelReply(text="Done.").as_message() == {"role": "assistant", "content": "Done."}


def test_a_trial_without_a_model_client_reports_no_usage(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        def run(inp, ctx):
            return "no model needed"
        """
    )
    request = _request(entrypoint)
    stream = cast("IO[bytes]", _Host())
    trial = dataclasses.replace(prepare_trial(request, ProtocolWriter(stream)), model=None)
    result = run_trial(request, trial)
    assert result.outcome is AgentOutcome.COMPLETED
    assert result.tokens == TokenUsage()


def _channel(host: _Host) -> HostChannel:
    stream = cast("IO[bytes]", host)
    return HostChannel(ProtocolWriter(stream), stream)


def test_a_closed_channel_rejects_a_tool_call() -> None:
    host = _Host()
    channel = _channel(host)
    host.send(b"")
    with pytest.raises(ModelError, match="closed the model channel"):
        channel.tool("lookup_order", {})
    with pytest.raises(ModelError, match="closed the model channel"):
        channel.tool("lookup_order", {})


def test_a_tool_request_over_the_protocol_limit_is_the_agents_mistake() -> None:
    channel = _channel(_Host())
    with pytest.raises(ToolArgumentsError, match="the tool request takes") as caught:
        channel.tool("lookup_order", {"blob": "x" * MAX_MESSAGE_BYTES})
    assert caught.value.tool == "lookup_order"


def test_a_model_reply_does_not_answer_a_tool_call() -> None:
    host = _Host()

    def model_instead(message: ToolRequestMessage) -> bytes:
        reply = ModelReplyMessage(id=message.id, response=_response("no"))
        return reply.model_dump_json().encode() + b"\n"

    host.tool_answer = model_instead
    with pytest.raises(ModelError, match="model reply"):
        _channel(host).tool("lookup_order", {})


def test_a_tool_reply_does_not_answer_a_model_call() -> None:
    def tool_instead(request: ModelRequestMessage) -> bytes:
        reply = ToolReplyMessage(id=request.id, action="answer", value={})
        return reply.model_dump_json().encode() + b"\n"

    host = _Host(tool_instead)
    with pytest.raises(ModelError, match="tool reply"):
        _channel(host)(ModelRequest(messages=(ChatMessage(role="user", content="hi"),)))


def test_a_reply_for_an_unknown_call_is_ignored() -> None:
    host = _Host()
    stray = ToolReplyMessage(id="nope", action="answer", value={})
    host.send(stray.model_dump_json().encode() + b"\n")
    host.send(b"\n")
    host.tool_answer = _tool_reply
    reply = _channel(host).tool("lookup_order", {})
    assert reply.action == "answer"
    assert reply.value == {"ok": True}


class _LiveHost(ModelHost):
    """Answers ``execute``, then the value the runner reports."""

    def __init__(self) -> None:
        super().__init__(lambda request: None)
        self.results: list[ToolResultMessage] = []

    def write(self, data: bytes) -> int:
        self.output += data
        for line in data.splitlines():
            message = parse_runner_message(line)
            if isinstance(message, ToolRequestMessage):
                self.tool_requests.append(message)
                reply = ToolReplyMessage(id=message.id, action="execute")
                self._replies.put(reply.model_dump_json().encode() + b"\n")
            elif isinstance(message, ToolResultMessage):
                self.results.append(message)
                reply = ToolReplyMessage(
                    id=message.id, action="answer", value=message.value, error=message.error
                )
                self._replies.put(reply.model_dump_json().encode() + b"\n")
        return len(data)


def test_execute_runs_the_body_and_returns_the_hosts_answer() -> None:
    def lookup_order(order_id: str) -> dict[str, str]:
        return {"id": order_id, "status": "lived"}

    host = _LiveHost()
    reply = _channel(host).tool("lookup_order", {"order_id": "1002"}, body=lookup_order)
    assert reply.action == "answer"
    assert reply.value == {"id": "1002", "status": "lived"}
    assert host.results[0].value == {"id": "1002", "status": "lived"}


def test_a_closed_channel_and_a_model_reply_fail_the_live_result() -> None:
    def lookup_order(order_id: str) -> dict[str, str]:
        return {"id": order_id}

    class _Close(ModelHost):
        def __init__(self) -> None:
            super().__init__(lambda request: None)

        def write(self, data: bytes) -> int:
            self.output += data
            for line in data.splitlines():
                message = parse_runner_message(line)
                if isinstance(message, ToolRequestMessage):
                    reply = ToolReplyMessage(id=message.id, action="execute")
                    self._replies.put(reply.model_dump_json().encode() + b"\n")
                elif isinstance(message, ToolResultMessage):
                    self._replies.put(b"")
            return len(data)

    with pytest.raises(ModelError, match="closed the model channel"):
        _channel(_Close()).tool("lookup_order", {"order_id": "1"}, body=lookup_order)

    class _ModelReply(_Close):
        def write(self, data: bytes) -> int:
            self.output += data
            for line in data.splitlines():
                message = parse_runner_message(line)
                if isinstance(message, ToolRequestMessage):
                    reply = ToolReplyMessage(id=message.id, action="execute")
                    self._replies.put(reply.model_dump_json().encode() + b"\n")
                elif isinstance(message, ToolResultMessage):
                    answered = ModelReplyMessage(id=message.id, response=_response("no"))
                    self._replies.put(answered.model_dump_json().encode() + b"\n")
            return len(data)

    with pytest.raises(ModelError, match="tool result with a model reply"):
        _channel(_ModelReply()).tool("lookup_order", {"order_id": "1"}, body=lookup_order)

    leaked = _channel(_LiveHost())
    leaked._exchange_result = lambda message: ModelReplyMessage(  # type: ignore[method-assign]
        id="m1", response=_response("no")
    )
    with pytest.raises(ModelError, match="tool result with a model reply"):
        leaked.tool("lookup_order", {"order_id": "1"}, body=lookup_order)

    channel = _channel(_Host())
    channel._closed = "already closed"
    closed = channel._exchange_result(ToolResultMessage(id="t1"))
    assert isinstance(closed, ModelError)
    broken = _channel(_Host())
    broken._writer.broken = True
    failed = broken._exchange_result(ToolResultMessage(id="t1"))
    assert isinstance(failed, ModelError)
    assert "stopped reading" in str(failed)


def test_a_protocol_violation_fails_the_trial(agent_code: Callable[[str], str]) -> None:
    entrypoint = agent_code(
        """
        from agenttrust.errors import ProtocolViolation

        def run(inp, ctx):
            raise ProtocolViolation("the host broke the protocol")
        """
    )
    result = _run(_request(entrypoint), _Host())
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error is not None
    assert result.error.type == "ProtocolError"
    assert "broke the protocol" in result.error.message


def test_execute_without_a_body_reports_the_error() -> None:
    host = _LiveHost()
    reply = _channel(host).tool("lookup_order", {})
    assert reply.action == "answer"
    assert reply.error is not None
    assert "has no body" in reply.error
