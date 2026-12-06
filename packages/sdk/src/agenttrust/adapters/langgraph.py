"""Run a LangGraph graph as an AgentTrust agent (``agent.adapter: langgraph``).

Install with ``agenttrust[langgraph]``. The graph keeps its usual shape; two wrappers
route what AgentTrust must see:

- ``chat_model(fallback)`` is a chat model that, inside a trial, asks ``ctx.model``
  (the platform's gateway: recorded, replayed, never a key in the sandbox) and, outside
  a trial, delegates to ``fallback``, such as ``ChatOpenAI(...)``;
- ``route_tools(tools)`` wraps LangChain tools so that, inside a trial, each call goes
  through the tool router, which asks the host (mocks, guards, injections and the
  ``tool.call`` span) and, outside a trial, runs the tool itself.

The runner loads the compiled graph (or a function that returns it), sends the case's
messages as ``{"messages": [...]}``, opens an ``agent.step`` span for each node it runs,
and reports the content of the last AI message as the final answer. A graph with
another state schema can still run with the ``python`` adapter, calling the graph itself.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any, cast
from uuid import UUID

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.language_models import BaseChatModel, LanguageModelInput
from langchain_core.messages import (
    AIMessage,
    BaseMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import Runnable
from langchain_core.tools import BaseTool, ToolException
from langchain_core.tools import tool as as_langchain_tool
from langchain_core.utils.function_calling import convert_to_openai_tool

from agenttrust.context import AgentContext, TrialRun, active_trial, in_runner_process
from agenttrust.contract import AgentInput, AgentOutput, JsonValue
from agenttrust.errors import ToolError
from agenttrust.model import ModelError, ModelReply
from agenttrust.tools import register_body
from agenttrust.tracing import OpenSpan, Tracer

__all__ = [
    "AgentTrustChatModel",
    "NotAGraphError",
    "StepSpans",
    "as_agent",
    "chat_model",
    "route_tools",
]

_ROLES = {"system": SystemMessage, "user": HumanMessage, "assistant": AIMessage}


class NotAGraphError(TypeError):
    """The entry point is neither a LangGraph graph nor a function that returns one."""


# --------------------------------------------------------------------------- the model


def _text(message: BaseMessage) -> str:
    content = message.content
    if isinstance(content, str):
        return content
    return message.text


def _wire_message(message: BaseMessage) -> dict[str, JsonValue]:
    if isinstance(message, ToolMessage):
        return {"role": "tool", "tool_call_id": message.tool_call_id, "content": _text(message)}
    if isinstance(message, AIMessage):
        data: dict[str, JsonValue] = {"role": "assistant", "content": _text(message)}
        if message.tool_calls:
            data["tool_calls"] = [
                {"id": call["id"] or "", "name": call["name"], "arguments": call["args"]}
                for call in message.tool_calls
            ]
        return data
    role = "system" if isinstance(message, SystemMessage) else "user"
    return {"role": role, "content": _text(message)}


def _wire_tools(tools: Sequence[Mapping[str, Any]]) -> list[dict[str, JsonValue]]:
    wired: list[dict[str, JsonValue]] = []
    for item in tools:
        function = item.get("function", item)
        wired.append(
            {
                "name": function["name"],
                "description": function.get("description"),
                "input_schema": function.get("parameters"),
            }
        )
    return wired


def _ai_message(reply: ModelReply) -> AIMessage:
    usage = reply.usage
    return AIMessage(
        content=reply.text or "",
        tool_calls=[
            {"id": call.id, "name": call.name, "args": dict(call.arguments), "type": "tool_call"}
            for call in reply.tool_calls
        ],
        usage_metadata={
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "total_tokens": usage.input_tokens + usage.output_tokens,
        },
        response_metadata={"model_name": reply.model, "finish_reason": reply.finish_reason},
    )


class AgentTrustChatModel(BaseChatModel):
    """A chat model that answers with ``ctx.model`` inside a trial, ``fallback`` outside."""

    fallback: BaseChatModel | None = None

    @property
    def _llm_type(self) -> str:
        return "agenttrust"

    def bind_tools(
        self,
        tools: Sequence[Mapping[str, Any] | type | Callable[..., Any] | BaseTool],
        *,
        tool_choice: str | None = None,
        **kwargs: Any,
    ) -> Runnable[LanguageModelInput, AIMessage]:
        """Offer ``tools`` to the model. Inside a trial ``tool_choice`` is not sent."""
        formatted = [convert_to_openai_tool(item) for item in tools]
        if tool_choice is not None:
            kwargs["tool_choice"] = tool_choice
        return self.bind(tools=formatted, **kwargs)

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        trial = active_trial()
        if trial is None:
            return _result(self._fallback().invoke(messages, stop=stop, **kwargs))
        reply = trial.context.model.complete(
            [_wire_message(message) for message in messages],
            tools=_wire_tools(kwargs.get("tools", ())),
        )
        return _result(_ai_message(reply))

    async def _agenerate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        trial = active_trial()
        if trial is None:
            return _result(await self._fallback().ainvoke(messages, stop=stop, **kwargs))
        reply = await trial.context.model.acomplete(
            [_wire_message(message) for message in messages],
            tools=_wire_tools(kwargs.get("tools", ())),
        )
        return _result(_ai_message(reply))

    def _fallback(self) -> BaseChatModel:
        if self.fallback is None:
            raise ModelError(
                "outside AgentTrust this chat model needs a fallback: chat_model(ChatOpenAI(...))",
                code="model.not_connected",
                kind="ModelNotConnected",
            )
        return self.fallback


def _result(message: BaseMessage) -> ChatResult:
    return ChatResult(generations=[ChatGeneration(message=message)])


def chat_model(fallback: BaseChatModel | None = None) -> AgentTrustChatModel:
    """A chat model for a graph: ``ctx.model`` inside a trial, ``fallback`` outside."""
    return AgentTrustChatModel(fallback=fallback)


# --------------------------------------------------------------------------- the tools


def _tool_answer(value: JsonValue) -> str:
    return value if isinstance(value, str) else json.dumps(value)


class _RoutedTool(BaseTool):
    """A LangChain tool whose calls go through the tool router inside a trial."""

    wrapped: BaseTool
    handle_tool_error: bool = True

    def _run(self, *args: Any, run_manager: Any = None, **kwargs: Any) -> Any:
        trial = self._trial()
        if trial is None:
            return self.wrapped.invoke(kwargs if kwargs else (args[0] if args else {}))
        try:
            return _tool_answer(trial.context.tools.call(self.name, kwargs))
        except ToolError as error:
            raise ToolException(error.message) from None

    async def _arun(self, *args: Any, run_manager: Any = None, **kwargs: Any) -> Any:
        trial = self._trial()
        if trial is None:
            return await self.wrapped.ainvoke(kwargs if kwargs else (args[0] if args else {}))
        try:
            return _tool_answer(await trial.context.tools.acall(self.name, kwargs))
        except ToolError as error:
            raise ToolException(error.message) from None

    def _trial(self) -> TrialRun | None:
        trial = active_trial()
        if trial is None and in_runner_process():
            # A thread that lost the trial must not run the real tool (it may have effects).
            raise ToolException(f"tool '{self.name}': no active trial in this thread")
        return trial


def _live_body(tool: BaseTool) -> Callable[..., Any]:
    """The function a live call runs: the tool's own function, or its ``invoke``."""
    func = getattr(tool, "func", None)
    if callable(func):
        return cast("Callable[..., Any]", func)

    def invoke(**kwargs: Any) -> Any:
        return tool.invoke(kwargs)

    return invoke


def route_tools(tools: Sequence[BaseTool | Callable[..., Any]]) -> list[BaseTool]:
    """``tools`` wrapped for AgentTrust; plain functions become LangChain tools first.

    Each wrapped tool is also the body a live call runs, so the runner executes that
    tool rather than looking one up by name alone.
    """
    routed: list[BaseTool] = []
    for item in tools:
        original = item if isinstance(item, BaseTool) else as_langchain_tool(item)
        register_body(original.name, _live_body(original))
        routed.append(
            _RoutedTool(
                name=original.name,
                description=original.description,
                args_schema=original.args_schema,
                wrapped=original,
            )
        )
    return routed


# --------------------------------------------------------------------------- the runner


class StepSpans(BaseCallbackHandler):
    """Opens an ``agent.step`` span for each node of the graph while it runs."""

    def __init__(self, trial: TrialRun) -> None:
        self._trial = trial
        self._lock = threading.Lock()
        self._open: dict[UUID, OpenSpan] = {}

    def on_chain_start(
        self,
        serialized: dict[str, Any] | None,
        inputs: Any,
        *,
        run_id: UUID,
        metadata: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        node = (metadata or {}).get("langgraph_node")
        tracer = self._trial.tracer
        if tracer is None or node is None or kwargs.get("name") != node:
            return  # the graph itself, or a runnable inside a node
        if str(node).startswith("__"):
            return  # LangGraph's own start and end nodes
        span = _begin(tracer, self._trial, str(node))
        with self._lock:
            self._open[run_id] = span

    def on_chain_end(self, outputs: Any, *, run_id: UUID, **kwargs: Any) -> None:
        self._end(run_id, None)

    def on_chain_error(self, error: BaseException, *, run_id: UUID, **kwargs: Any) -> None:
        self._end(run_id, error)

    def _end(self, run_id: UUID, error: BaseException | None) -> None:
        with self._lock:
            span = self._open.pop(run_id, None)
        if span is not None:
            span.end(error)


def _begin(tracer: Tracer, trial: TrialRun, node: str) -> OpenSpan:
    return tracer.begin(
        "agent.step",
        {
            "agenttrust.step.index": trial.next_step_index(),
            "agenttrust.step.type": "act",
            "agenttrust.step.name": node,
        },
    )


def _graph(target: object) -> Any:
    if hasattr(target, "invoke"):
        return target
    if callable(target):
        built = target()
        if hasattr(built, "invoke"):
            return built
        raise NotAGraphError(
            f"the entry point returned a {type(built).__name__}, not a LangGraph graph"
        )
    raise NotAGraphError(f"the entry point is a {type(target).__name__}, not a LangGraph graph")


def _messages(inp: AgentInput) -> list[BaseMessage]:
    messages: list[BaseMessage] = []
    for message in inp.messages:
        if message.role == "tool":
            continue  # a tool message needs the call it answers; a case has none
        messages.append(_ROLES[message.role](content=message.content))
    return messages


def as_agent(target: object) -> Callable[[AgentInput, AgentContext], AgentOutput]:
    """The AgentTrust agent that runs the graph ``target`` (or the one it returns).

    Raises:
        NotAGraphError: ``target`` is neither a graph nor a function that returns one.
    """
    graph = _graph(target)

    def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
        trial = active_trial()
        config: dict[str, Any] = {"configurable": {"agenttrust": dict(inp.context)}}
        if trial is not None:
            config["callbacks"] = [StepSpans(trial)]
        state = graph.invoke({"messages": _messages(inp)}, config)
        history = state.get("messages", []) if isinstance(state, Mapping) else []
        last = history[-1] if history else None
        answer = _text(last) if isinstance(last, AIMessage) else None
        return AgentOutput(final_answer=answer)

    return run
