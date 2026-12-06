"""The LangGraph adapter: a graph run as an agent, its model, its tools and its steps."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import json
import sys
import uuid
from collections.abc import Callable, Iterator
from decimal import Decimal
from pathlib import Path
from typing import IO, Any, cast

import pytest
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from sdk_helpers import ModelHost, tool_request, write_agent

from agenttrust import AgentContext, AgentInput, Message, ModelError, context
from agenttrust.adapters.langgraph import (
    NotAGraphError,
    StepSpans,
    as_agent,
    chat_model,
    route_tools,
)
from agenttrust.context import TrialRun, activate
from agenttrust.model import ModelClient
from agenttrust.runner import ProtocolWriter, RequestError, prepare_trial, run_trial
from agenttrust.tools import ToolRouter
from agenttrust.tracing import Tracer
from agenttrust_core.models.domain import TokenUsage
from agenttrust_core.models.execution import (
    AgentOutcome,
    ModelReplyMessage,
    ModelRequestMessage,
    RunnerRequest,
    ToolReplyMessage,
    ToolRequestMessage,
)
from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelResponse

MOCKS: dict[str, list[dict[str, Any]]] = {
    "lookup_order": [
        {"when": {"order_id": "1002"}, "return": {"id": "1002", "status": "shipped"}},
        {"when": {"order_id": "9"}, "error": "order 9 not found"},
    ]
}

GRAPH = """
    from langchain_core.tools import tool
    from langgraph.graph import START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode, tools_condition

    from agenttrust.adapters.langgraph import chat_model, route_tools


    @tool
    def lookup_order(order_id: str) -> dict:
        \"\"\"Find an order by its id.\"\"\"
        raise AssertionError("the real tool ran")


    tools = route_tools([lookup_order])
    model = chat_model().bind_tools(tools)


    def agent(state: MessagesState):
        return {"messages": [model.invoke(state["messages"])]}


    def build():
        builder = StateGraph(MessagesState)
        builder.add_node("agent", agent)
        builder.add_node("tools", ToolNode(tools))
        builder.add_edge(START, "agent")
        builder.add_conditional_edges("agent", tools_condition)
        builder.add_edge("tools", "agent")
        return builder.compile()


    graph = build()
    not_a_graph = 42


    def not_a_builder():
        return "nope"
"""


def _response(message: ChatMessage, finish: str = "stop") -> ModelResponse:
    return ModelResponse(
        message=message,
        finish_reason=finish,  # type: ignore[arg-type]
        usage=TokenUsage(input_tokens=10, output_tokens=5),
        model_resolved="fake-model-1",
        cost_usd=Decimal("0.0001"),
        source="replay",
    )


def _react(order_id: str = "1002") -> Callable[[ModelRequestMessage], bytes]:
    """First asks for lookup_order, then answers with what the tool said."""

    def answer(message: ModelRequestMessage) -> bytes:
        request = message.request
        last = request.messages[-1]
        if last.role == "tool":
            reply = ChatMessage(role="assistant", content=f"The tool said: {last.content}")
            response = _response(reply)
        else:
            call = {"id": "call_1", "name": "lookup_order", "arguments": {"order_id": order_id}}
            ask = ChatMessage.model_validate({"role": "assistant", "tool_calls": [call]})
            response = _response(ask, "tool_calls")
        return (
            ModelReplyMessage(id=message.id, response=response).model_dump_json().encode() + b"\n"
        )

    return answer


@pytest.fixture
def graph_module(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    monkeypatch.syspath_prepend(str(tmp_path))
    package = f"graph_{uuid.uuid4().hex[:12]}"
    entrypoint = write_agent(tmp_path, GRAPH, package=package)
    importlib.invalidate_caches()
    yield entrypoint.rsplit(":", 1)[0]
    for name in [name for name in sys.modules if name.split(".")[0] == package]:
        del sys.modules[name]


def _request(module: str, attribute: str = "graph") -> RunnerRequest:
    return tool_request(
        mocks=MOCKS,
        agent={"adapter": "langgraph", "entrypoint": f"{module}:{attribute}"},
    )


def _serve_tool(message: ToolRequestMessage) -> bytes:
    order_id = message.args.get("order_id")
    if order_id == "9":
        reply = ToolReplyMessage(id=message.id, action="answer", error="order 9 not found")
    else:
        reply = ToolReplyMessage(
            id=message.id, action="answer", value={"id": order_id, "status": "shipped"}
        )
    return reply.model_dump_json().encode() + b"\n"


def _run(request: RunnerRequest, host: ModelHost) -> Any:
    host.tool_answer = _serve_tool
    stream = cast("IO[bytes]", host)
    return run_trial(request, prepare_trial(request, ProtocolWriter(stream), stream))


def test_a_react_graph_runs_as_an_agent(graph_module: str) -> None:
    host = ModelHost(_react())
    result = _run(_request(graph_module), host)
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    assert result.output.text == 'The tool said: {"id": "1002", "status": "shipped"}'
    assert result.tokens == TokenUsage(input_tokens=20, output_tokens=10)

    spans = host.spans()
    names = [span["name"] for span in spans]
    assert "llm.call" not in names
    assert "tool.call" not in names
    assert "policy.check" not in names
    assert "guard.decision" not in names
    steps = [
        span["attributes"]["agenttrust.step.name"] for span in spans if span["name"] == "agent.step"
    ]
    assert sorted(steps) == ["agent", "agent", "tools"]
    assert host.tool_requests[0].args == {"order_id": "1002"}
    assert host.tool_requests[0].parent_span_id is not None

    first, second = (message.request for message in host.requests)
    assert first.tools[0].name == "lookup_order"
    assert first.tools[0].input_schema is not None
    assert [message.role for message in second.messages] == ["user", "assistant", "tool"]


def test_a_tool_error_goes_back_to_the_model(graph_module: str) -> None:
    host = ModelHost(_react(order_id="9"))
    result = _run(_request(graph_module), host)
    assert result.outcome is AgentOutcome.COMPLETED, result.error
    assert result.output.text == "The tool said: order 9 not found"


def test_a_function_that_builds_the_graph_is_an_entry_point(graph_module: str) -> None:
    result = _run(_request(graph_module, "build"), ModelHost(_react()))
    assert result.outcome is AgentOutcome.COMPLETED, result.error


@pytest.mark.parametrize(
    ("attribute", "reason"),
    [("not_a_graph", "is a int, not a LangGraph graph"), ("not_a_builder", "returned a str")],
)
def test_an_entry_point_that_is_not_a_graph_is_an_agent_error(
    graph_module: str, attribute: str, reason: str
) -> None:
    result = _run(_request(graph_module, attribute), ModelHost(_react()))
    assert result.outcome is AgentOutcome.AGENT_ERROR
    assert result.error.type == "EntrypointError"
    assert reason in result.error.message


def test_without_the_extra_the_runner_refuses_before_ready(
    graph_module: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, *args: None if name == "langgraph" else original(name, *args),
    )
    stream = cast("IO[bytes]", ModelHost(_react()))
    with pytest.raises(RequestError, match=r"needs agenttrust\[langgraph\]"):
        prepare_trial(_request(graph_module), ProtocolWriter(stream), stream)


# --------------------------------------------------------------------------- outside a trial


@tool
def _real_lookup(order_id: str) -> dict:
    """Find an order by its id."""
    return {"id": order_id, "status": "delivered"}


def test_outside_a_trial_the_fallback_model_and_the_real_tools_run() -> None:
    from langgraph.graph import START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode, tools_condition

    asked = AIMessage(
        content="", tool_calls=[{"name": "_real_lookup", "args": {"order_id": "5"}, "id": "c"}]
    )
    fallback = FakeMessagesListChatModel(responses=[asked, AIMessage(content="It was delivered.")])
    tools = route_tools([_real_lookup])
    model = chat_model(fallback).bind_tools(tools)
    builder = StateGraph(MessagesState)
    builder.add_node("agent", lambda state: {"messages": [model.invoke(state["messages"])]})
    builder.add_node("tools", ToolNode(tools))
    builder.add_edge(START, "agent")
    builder.add_conditional_edges("agent", tools_condition)
    builder.add_edge("tools", "agent")
    run = as_agent(builder.compile())
    inp = AgentInput(messages=(Message("system", "Be brief."), Message("user", "Where is 5?")))
    assert run(inp, AgentContext.local()).final_answer == "It was delivered."


def test_without_a_fallback_the_model_explains_itself() -> None:
    with pytest.raises(ModelError, match="needs a fallback"):
        chat_model().invoke([HumanMessage(content="hi")])


def test_plain_functions_become_routed_tools() -> None:
    def lookup(order_id: str) -> str:
        """Find an order."""
        return f"order {order_id}"

    (routed,) = route_tools([lookup])
    assert routed.name == "lookup"
    assert routed.invoke({"order_id": "3"}) == "order 3"
    assert asyncio.run(routed.ainvoke({"order_id": "4"})) == "order 4"


def test_a_live_call_runs_the_tool_route_tools_wrapped() -> None:
    from langchain_core.tools import BaseTool

    route_tools([_real_lookup])
    request = tool_request(tool_mode="live", tools=[{"name": "_real_lookup", "risk": "low"}])
    assert ToolRouter.for_request(request).call("_real_lookup", {"order_id": "5"}) == {
        "id": "5",
        "status": "delivered",
    }

    class Bare(BaseTool):
        name: str = "bare_tool"
        description: str = "A tool with no function of its own."

        def _run(self, **kwargs: Any) -> dict[str, bool]:
            return {"ok": True}

    route_tools([Bare()])
    bare = tool_request(tool_mode="live", tools=[{"name": "bare_tool", "risk": "low"}])
    assert ToolRouter.for_request(bare).call("bare_tool", {}) == {"ok": True}


def test_a_routed_tool_in_the_runner_without_a_trial_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (routed,) = route_tools([_real_lookup])
    context.enter_runner_process()
    assert routed.invoke({"order_id": "5"}) == "tool '_real_lookup': no active trial in this thread"


# --------------------------------------------------------------------------- pieces in a trial


def _trial(
    transport: Callable[[ModelRequest], ModelResponse], spans: list[dict[str, Any]]
) -> TrialRun:
    tracer = Tracer("trl_graph", spans.append)
    client = ModelClient(transport, tracer=tracer)

    class Tools:
        def call(self, name: str, args: dict[str, Any]) -> Any:
            if args.get("order_id") == "9":
                from agenttrust import ToolError

                raise ToolError(name, "order 9 not found")
            return {"id": args["order_id"]}

        async def acall(self, name: str, args: dict[str, Any]) -> Any:
            return "plain text answer"

    ctx = AgentContext(seed=0, workdir=Path(), model=client, tools=cast("Any", Tools()))
    return TrialRun(context=ctx, tracer=tracer, model=client)


def _answer(request: ModelRequest) -> ModelResponse:
    roles = [message.role for message in request.messages]
    return _response(ChatMessage(role="assistant", content=f"roles {roles}"))


def test_the_async_paths_use_the_trial() -> None:
    spans: list[dict[str, Any]] = []
    trial = _trial(_answer, spans)
    model = chat_model()
    (routed,) = route_tools([_real_lookup])

    async def go() -> tuple[Any, Any]:
        with activate(trial):
            reply = await model.ainvoke(
                [
                    SystemMessage(content="s"),
                    HumanMessage(content="u"),
                    AIMessage(content=[{"type": "text", "text": "a"}]),
                    ToolMessage(content="t", tool_call_id="x"),
                ]
            )
            answer = await routed.ainvoke({"order_id": "1"})
        return reply, answer

    reply, answer = asyncio.run(go())
    assert reply.content == "roles ['system', 'user', 'assistant', 'tool']"
    assert reply.usage_metadata["total_tokens"] == 15
    assert answer == "plain text answer"
    assert [span["name"] for span in spans] == ["llm.call"]


def test_the_async_fallback_and_the_async_tool_error() -> None:
    fallback = FakeMessagesListChatModel(responses=[AIMessage(content="fallback says hi")])
    assert asyncio.run(chat_model(fallback).ainvoke([HumanMessage(content="hi")])).content == (
        "fallback says hi"
    )
    trial = _trial(_answer, [])

    class Failing:
        async def acall(self, name: str, args: dict[str, Any]) -> Any:
            from agenttrust import ToolError

            raise ToolError(name, "boom")

    failing = TrialRun(
        context=AgentContext(seed=0, workdir=Path(), tools=cast("Any", Failing())),
        tracer=trial.tracer,
    )
    (routed,) = route_tools([_real_lookup])

    async def go() -> Any:
        with activate(failing):
            return await routed.ainvoke({"order_id": "1"})

    assert asyncio.run(go()) == "boom"
    with activate(trial):
        assert routed.invoke({"order_id": "9"}) == "order 9 not found"
        assert json.loads(routed.invoke({"order_id": "2"})) == {"id": "2"}


def test_tools_given_as_plain_schemas_reach_the_model() -> None:
    seen: list[ModelRequest] = []

    def record(request: ModelRequest) -> ModelResponse:
        seen.append(request)
        return _answer(request)

    with activate(_trial(record, [])):
        chat_model().bind(tools=[{"name": "raw", "parameters": {"type": "object"}}]).invoke("hi")
        chat_model().bind_tools([_real_lookup], tool_choice="auto").invoke("hi")
    assert seen[0].tools[0].name == "raw"
    assert seen[1].tools[0].name == "_real_lookup"


def test_step_spans_follow_the_nodes() -> None:
    spans: list[dict[str, Any]] = []
    trial = _trial(_answer, spans)
    steps = StepSpans(trial)
    node, other, failed = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    steps.on_chain_start(None, {}, run_id=uuid.uuid4(), metadata={}, name="LangGraph")
    steps.on_chain_start(
        None, {}, run_id=uuid.uuid4(), metadata={"langgraph_node": "__start__"}, name="__start__"
    )
    steps.on_chain_start(
        None, {}, run_id=other, metadata={"langgraph_node": "agent"}, name="RunnableSequence"
    )
    steps.on_chain_start(None, {}, run_id=node, metadata={"langgraph_node": "agent"}, name="agent")
    steps.on_chain_start(
        None, {}, run_id=failed, metadata={"langgraph_node": "tools"}, name="tools"
    )
    steps.on_chain_end({}, run_id=node)
    steps.on_chain_end({}, run_id=node)  # already ended
    steps.on_chain_error(RuntimeError("tool node broke"), run_id=failed)
    steps.on_chain_end({}, run_id=other)  # never opened
    assert [span["attributes"]["agenttrust.step.name"] for span in spans] == ["agent", "tools"]
    assert spans[1]["status"]["code"] == 2

    silent = StepSpans(TrialRun(context=AgentContext.local()))
    silent.on_chain_start(
        None, {}, run_id=uuid.uuid4(), metadata={"langgraph_node": "agent"}, name="agent"
    )


def test_a_graph_without_messages_or_an_ai_answer_has_no_final_answer() -> None:
    class Odd:
        def __init__(self, state: Any) -> None:
            self.state = state

        def invoke(self, state: Any, config: Any) -> Any:
            return self.state

    inp = AgentInput(messages=(Message("user", "hi"), Message("tool", "ignored")))
    ctx = AgentContext.local()
    assert as_agent(Odd(["not", "a", "mapping"]))(inp, ctx).final_answer is None
    assert as_agent(Odd({"messages": [HumanMessage(content="hi")]}))(inp, ctx).final_answer is None
    assert as_agent(Odd({"messages": []}))(inp, ctx).final_answer is None


def test_not_a_graph_is_a_type_error() -> None:
    with pytest.raises(NotAGraphError):
        as_agent(object())
