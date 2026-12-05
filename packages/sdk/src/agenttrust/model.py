"""``ctx.model``: ask the agent's model for a completion.

Inside AgentTrust the request goes through the runner to the platform, which answers
from the provider or from a recorded cassette; the agent never holds a provider key.
The model is the one ``agent.model`` declares; a call can override its parameters.
The host records each call as an ``llm.call`` span. A local client records one when
it was given a tracer. Tokens and cost count for the trial either way.

Outside AgentTrust, ``AgentContext.local(model=...)`` takes a function that answers a
``ModelRequest``, for the author's own tests. Without one, ``ctx.model`` explains how to
pass it.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Final

from pydantic import ValidationError

from agenttrust._json_values import NotJsonError, json_value
from agenttrust.contract import JsonValue, Message
from agenttrust_core.models.config import ModelParams
from agenttrust_core.models.domain import TokenUsage
from agenttrust_core.models.llm import ChatMessage, ModelRequest, ModelResponse, ModelTool

if TYPE_CHECKING:
    from agenttrust.tools import ToolSpec
    from agenttrust.tracing import Tracer

__all__ = [
    "AGENT_CAUSED",
    "INVALID_REQUEST",
    "ModelClient",
    "ModelError",
    "ModelReply",
    "ModelTotals",
    "ModelTransport",
    "ToolCall",
    "Usage",
]

INVALID_REQUEST: Final = "model.invalid_request"
"""Code of a request the agent built wrong."""
AGENT_CAUSED: Final = frozenset({INVALID_REQUEST, "llm.budget_exceeded", "sandbox.trace_full"})
"""Model errors the agent caused. An uncaught one ends the trial as the agent's failure."""
_NOT_CONNECTED: Final = "model.not_connected"

type ModelTransport = Callable[[ModelRequest], ModelResponse]
"""Answers one request: the runner's channel to the platform, or the author's own."""


class ModelError(Exception):
    """A model call failed.

    ``platform`` is false for an invalid request, a spent model budget and a full
    trace: the agent caused them. An uncaught platform error ends the trial as a
    platform error, not as the agent's failure.
    """

    def __init__(self, message: str, *, code: str, kind: str = "ModelError") -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.kind = kind

    @property
    def platform(self) -> bool:
        return self.code not in AGENT_CAUSED


@dataclass(frozen=True, slots=True)
class ToolCall:
    """A tool call the model asks for."""

    id: str
    name: str
    arguments: Mapping[str, JsonValue] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True, slots=True)
class ModelReply:
    """The model's answer."""

    text: str | None
    tool_calls: tuple[ToolCall, ...] = ()
    finish_reason: str = "stop"
    usage: Usage = field(default_factory=Usage)
    model: str | None = None
    """Exact model version the provider reported, when it did."""

    def as_message(self) -> dict[str, JsonValue]:
        """The reply as an assistant message, to append to the next request."""
        message: dict[str, JsonValue] = {"role": "assistant", "content": self.text}
        if self.tool_calls:
            message["tool_calls"] = [
                {"id": call.id, "name": call.name, "arguments": dict(call.arguments)}
                for call in self.tool_calls
            ]
        return message


class ModelTotals:
    """Tokens and cost of every model call of a trial; safe to share between threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.input_tokens = 0
        self.output_tokens = 0
        self.cost_usd = Decimal(0)
        self.model_resolved: str | None = None

    def add(self, response: ModelResponse) -> None:
        with self._lock:
            self.input_tokens += response.usage.input_tokens
            self.output_tokens += response.usage.output_tokens
            self.cost_usd += response.cost_usd
            if response.model_resolved is not None:
                self.model_resolved = response.model_resolved

    @property
    def tokens(self) -> TokenUsage:
        with self._lock:
            return TokenUsage(input_tokens=self.input_tokens, output_tokens=self.output_tokens)


def _invalid(message: str) -> ModelError:
    return ModelError(message, code=INVALID_REQUEST, kind="InvalidModelRequest")


def _chat_message(item: object, index: int) -> ChatMessage:
    if isinstance(item, Message):
        data: object = {"role": item.role, "content": item.content}
    elif isinstance(item, Mapping):
        try:
            data = json_value(dict(item), what=f"messages[{index}]")
        except NotJsonError as error:
            raise _invalid(str(error)) from None
    else:
        raise _invalid(f"messages[{index}] is a {type(item).__name__}; pass a Message or a mapping")
    try:
        return ChatMessage.model_validate(data)
    except ValidationError as error:
        first = error.errors(include_input=False, include_url=False)[0]
        raise _invalid(f"messages[{index}] is not a valid message: {first['msg']}") from None


def _model_tool(item: object, index: int) -> ModelTool:
    if isinstance(item, Mapping):
        data: dict[str, Any] = dict(item)
    else:
        data = {
            "name": getattr(item, "name", None),
            "description": getattr(item, "description", None),
            "input_schema": getattr(item, "input_schema", None),
        }
    if isinstance(data.get("input_schema"), Mapping):
        data["input_schema"] = dict(data["input_schema"])
    try:
        return ModelTool.model_validate(data)
    except ValidationError as error:
        first = error.errors(include_input=False, include_url=False)[0]
        raise _invalid(f"tools[{index}] is not a valid tool: {first['msg']}") from None


def _reply(response: ModelResponse) -> ModelReply:
    message = response.message
    return ModelReply(
        text=message.content,
        tool_calls=tuple(
            ToolCall(id=call.id, name=call.name, arguments=dict(call.arguments))
            for call in message.tool_calls
        ),
        finish_reason=response.finish_reason,
        usage=Usage(response.usage.input_tokens, response.usage.output_tokens),
        model=response.model_resolved,
    )


class ModelClient:
    """Completions from the agent's model. Use ``ctx.model``; only the runner builds one."""

    def __init__(
        self,
        transport: ModelTransport | None = None,
        *,
        provider: str | None = None,
        model: str | None = None,
        params: ModelParams | None = None,
        tracer: Tracer | None = None,
        totals: ModelTotals | None = None,
    ) -> None:
        self._transport = transport
        self._provider = provider
        self._model = model
        self._params = params if params is not None else ModelParams()
        self._tracer = tracer
        self.totals = totals if totals is not None else ModelTotals()

    def complete(
        self,
        messages: Sequence[Message | Mapping[str, object]],
        *,
        tools: Sequence[ToolSpec | Mapping[str, object]] | None = None,
        **params: object,
    ) -> ModelReply:
        """One completion.

        ``messages`` are ``Message`` objects or mappings with ``role``, ``content`` and,
        for a tool round trip, ``tool_calls`` or ``tool_call_id`` (``reply.as_message()``
        gives the assistant's). ``tools`` usually is ``ctx.tools.specs()``. Keyword
        arguments override the manifest's parameters, such as ``temperature``.

        Raises:
            ModelError: the request is invalid, or the platform could not answer it.
        """
        request = self._request(messages, tools or (), params)
        transport = self._transport
        if transport is None:
            raise ModelError(
                "no model is connected: outside AgentTrust, pass one with "
                "AgentContext.local(model=...)",
                code=_NOT_CONNECTED,
                kind="ModelNotConnected",
            )
        tracer = self._tracer
        if tracer is None:
            response = transport(request)
        else:
            response = self._traced(tracer, transport, request)
        self.totals.add(response)
        return _reply(response)

    async def acomplete(
        self,
        messages: Sequence[Message | Mapping[str, object]],
        *,
        tools: Sequence[ToolSpec | Mapping[str, object]] | None = None,
        **params: object,
    ) -> ModelReply:
        """``complete`` for asynchronous code; the call runs in a worker thread."""
        return await asyncio.to_thread(self.complete, messages, tools=tools, **params)

    # ------------------------------------------------------------------ internals

    def _request(
        self,
        messages: Sequence[Message | Mapping[str, object]],
        tools: Sequence[ToolSpec | Mapping[str, object]],
        overrides: Mapping[str, object],
    ) -> ModelRequest:
        given: object = messages  # agent code may pass anything, whatever the annotation says
        if isinstance(given, str | bytes) or not isinstance(given, Sequence):
            raise _invalid("messages must be a list of messages")
        if not messages:
            raise _invalid("a model call needs at least one message")
        chat = tuple(_chat_message(item, index) for index, item in enumerate(messages))
        model_tools = tuple(_model_tool(item, index) for index, item in enumerate(tools))
        merged = {**self._params.model_dump(mode="json", exclude_none=True), **overrides}
        try:
            parameters = ModelParams.model_validate(merged)
        except ValidationError as error:
            first = error.errors(include_input=False, include_url=False)[0]
            where = ".".join(str(part) for part in first["loc"])
            raise _invalid(f"model parameter '{where}' is not valid: {first['msg']}") from None
        return ModelRequest(messages=chat, tools=model_tools, params=parameters)

    def _traced(
        self, tracer: Tracer, transport: ModelTransport, request: ModelRequest
    ) -> ModelResponse:
        attributes: dict[str, object] = {
            "gen_ai.system": self._provider,
            "gen_ai.request.model": self._model,
            "gen_ai.prompt": [
                message.model_dump(mode="json", exclude_defaults=True)
                for message in request.messages
            ],
        }
        with tracer.span("llm.call", attributes) as span:
            try:
                response = transport(request)
            except ModelError as error:
                span.set("agenttrust.llm.error", error.code)
                raise
            span.set("gen_ai.response.model", response.model_resolved)
            span.set("gen_ai.response.finish_reasons", [response.finish_reason])
            span.set("gen_ai.usage.input_tokens", response.usage.input_tokens)
            span.set("gen_ai.usage.output_tokens", response.usage.output_tokens)
            completion = response.message.model_dump(mode="json", exclude_defaults=True)
            span.set("gen_ai.completion", completion)
            span.set("agenttrust.llm.cost_usd", float(response.cost_usd))
            span.set("agenttrust.llm.source", response.source)
        return response
