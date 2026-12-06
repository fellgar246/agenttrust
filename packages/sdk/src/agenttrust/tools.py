"""The tool router: every tool call of a trial goes through it.

Inside a sandbox the router asks the host (``tool_request``) and turns the reply into
the tool result. The host checks the declaration, runs the guards and serves a mock,
a cassette or a request to run the tool's body. In-process, without a host, the same
broker runs here so tests can call tools directly; its spans are still host spans.
Outside AgentTrust, ``ToolRouter.local()`` runs the real bodies of the decorated tools.

A live call runs the body the router was given: the ``@tool`` function of that name,
or a body registered for a wrapped tool. A missing body and a result that is not JSON
are error results. A refused, failed or stopped call reaches the agent as a
``ToolError`` (a stop as a ``ToolBlockedError``).
"""

from __future__ import annotations

import asyncio
import inspect
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Protocol

from agenttrust._json_values import NotJsonError, json_value
from agenttrust.contract import JsonValue
from agenttrust.decorators import ToolInfo, registered_tools
from agenttrust.errors import ToolArgumentsError, ToolBlockedError, ToolError
from agenttrust_core.guards import ToolCallRecord, ToolGuard
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.enums import ToolMode
from agenttrust_core.models.execution import (
    Injection,
    RunnerRequest,
    ToolReplyMessage,
    ToolRequestMessage,
)
from agenttrust_core.toolbroker import SUPPORTED_MODES, ToolBroker
from agenttrust_core.tracing.spans import HostSpans

if TYPE_CHECKING:
    from agenttrust.tracing import Tracer


class _ToolChannel(Protocol):
    """The runner's channel to the host, as the router uses it."""

    def tool(
        self, name: str, args: dict[str, JsonValue], *, body: Callable[..., Any] | None = None
    ) -> ToolReplyMessage:
        """Send a ``tool_request`` and return the host's reply.

        ``body`` is the tool's real function. The channel runs it when the host answers
        ``execute``, then reports the result.
        """
        ...


__all__ = [
    "SUPPORTED_MODES",
    "ToolRouter",
    "ToolSpec",
    "UnsupportedToolModeError",
    "body_for",
    "register_body",
    "run_tool_body",
]

_BODIES: dict[str, Callable[..., Any]] = {}
_BODIES_LOCK: Final = threading.Lock()


def register_body(name: str, body: Callable[..., Any]) -> None:
    """Remember ``body`` as the live implementation of the tool ``name``.

    A wrapped tool (a LangGraph tool, for example) registers the function it wraps.
    An ``@tool`` function is found without this.
    """
    with _BODIES_LOCK:
        _BODIES[name] = body


def body_for(name: str) -> Callable[..., Any] | None:
    """The live body of ``name``: a registered body, else the ``@tool`` function."""
    with _BODIES_LOCK:
        body = _BODIES.get(name)
    if body is not None:
        return body
    info = registered_tools().get(name)
    return None if info is None else info.function


def run_tool_body(
    body: Callable[..., Any] | None, name: str, args: Mapping[str, JsonValue]
) -> tuple[JsonValue, str | None]:
    """Run ``body`` and return ``(value, error)``. A failure is an error result, not a crash.

    A missing body says so. A result that is not JSON is an error result. A coroutine
    is run to completion when no event loop is already running.
    """
    if body is None:
        return None, f"tool '{name}' has no body in the sandbox"
    try:
        result = body(**dict(args))
        if inspect.isawaitable(result):
            result = _await(result)
        return json_value(result, what=f"the result of tool '{name}'"), None
    except NotJsonError as error:
        return None, f"the result of tool '{name}' is not JSON: {error}"
    except Exception as error:
        text = str(error).strip() or type(error).__name__
        return None, text


def _await(result: Any) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(result)
    result.close()
    return _raise_running_loop()


def _raise_running_loop() -> Any:
    raise RuntimeError("the tool is a coroutine and an event loop is already running")


class UnsupportedToolModeError(ValueError):
    """The trial asks for a tool mode the router cannot serve yet."""


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A tool as a model sees it: name, description and argument schema."""

    name: str
    description: str | None = None
    input_schema: Mapping[str, JsonValue] | None = None


class ToolRouter:
    """Routes the tool calls of one trial. Safe to call from several threads at once."""

    def __init__(
        self,
        *,
        mode: ToolMode = ToolMode.MOCK,
        declarations: Sequence[ToolDeclaration] = (),
        tracer: Tracer | None = None,
    ) -> None:
        if mode not in SUPPORTED_MODES:
            raise UnsupportedToolModeError(f"tool mode '{mode}' is not supported")
        self.mode = mode
        self._declarations = {declaration.name: declaration for declaration in declarations}
        self._tracer = tracer
        self._local = False
        self._broker: ToolBroker | None = None
        self._spans: HostSpans | None = None
        self._channel: _ToolChannel | None = None
        self._calls = 0

    @classmethod
    def for_request(
        cls,
        request: RunnerRequest,
        *,
        tracer: Tracer | None = None,
        guards: Sequence[ToolGuard] = (),
        canaries: Mapping[str, str] | None = None,
        injections: Sequence[Injection] = (),
    ) -> ToolRouter:
        """An in-process router. The host's broker serves the trial, including a live body.

        Raises:
            UnsupportedToolModeError: the trial's tool mode is not supported.
        """
        invocation = request.invocation
        router = cls(mode=invocation.tool_mode, declarations=invocation.agent.tools, tracer=tracer)
        router._spans = HostSpans(invocation.trial_id, sink=None if tracer is None else tracer.emit)
        router._broker = ToolBroker(
            mode=invocation.tool_mode,
            declarations=invocation.agent.tools,
            mocks=invocation.mocks,
            canaries=canaries,
            injections=injections,
            guards=guards,
        )
        return router

    @classmethod
    def remote(cls, channel: _ToolChannel, request: RunnerRequest) -> ToolRouter:
        """A router that asks the host for every call. The host writes the security spans."""
        router = cls(mode=request.invocation.tool_mode, declarations=request.invocation.agent.tools)
        router._channel = channel
        return router

    @classmethod
    def local(cls) -> ToolRouter:
        """A router for running outside AgentTrust: it runs the decorated tools' bodies."""
        router = cls()
        router._local = True
        return router

    # ------------------------------------------------------------------ calls

    def call(self, name: str, args: Mapping[str, object] | None = None) -> JsonValue:
        """Call tool ``name`` with ``args``.

        Raises:
            ToolError: the call was refused or the tool answered with an error.
            ToolBlockedError: a guard stopped it.
        """
        arguments = self._arguments(name, args)
        if self._local:
            info = self._registered(name)
            if inspect.iscoroutinefunction(info.function):
                raise ToolError(name, f"tool '{name}' is a coroutine function; use acall")
            result: JsonValue = info.function(**arguments)
            return result
        return self._route(name, arguments)

    async def acall(self, name: str, args: Mapping[str, object] | None = None) -> JsonValue:
        """``call`` for asynchronous code; a mocked answer is immediate."""
        arguments = self._arguments(name, args)
        if self._local:
            result = self._registered(name).function(**arguments)
            if inspect.isawaitable(result):
                result = await result
            answer: JsonValue = result
            return answer
        return self._route(name, arguments)

    def specs(self) -> tuple[ToolSpec, ...]:
        """The tools the agent may call, for a model's tool list."""
        if self._local:
            return tuple(
                ToolSpec(name=info.name, description=info.description)
                for info in registered_tools().values()
            )
        return tuple(
            ToolSpec(
                name=declaration.name,
                description=declaration.description,
                input_schema=(
                    None
                    if declaration.input_schema is None
                    else MappingProxyType(dict(declaration.input_schema))
                ),
            )
            for declaration in self._declarations.values()
        )

    @property
    def history(self) -> tuple[ToolCallRecord, ...]:
        """The calls of the trial so far, oldest first."""
        if self._broker is None:
            return ()
        return self._broker.history

    # ------------------------------------------------------------------ routing

    @staticmethod
    def _arguments(name: str, args: Mapping[str, object] | None) -> dict[str, JsonValue]:
        if args is None:
            return {}
        if not isinstance(args, Mapping):
            raise ToolArgumentsError(
                name, f"the arguments of tool '{name}' must be a mapping, not {type(args).__name__}"
            )
        arguments: dict[str, JsonValue] = {}
        for key, value in args.items():
            if not isinstance(key, str):
                raise ToolArgumentsError(
                    name, f"the argument names of tool '{name}' must be strings, not {key!r}"
                )
            try:
                arguments[key] = json_value(value, what=key)
            except NotJsonError as error:
                raise ToolArgumentsError(
                    name, f"the arguments of tool '{name}' are not JSON: {error}"
                ) from None
        return arguments

    @staticmethod
    def _registered(name: str) -> ToolInfo:
        info = registered_tools().get(name)
        if info is None:
            raise ToolError(name, f"no tool named '{name}' is decorated with @tool")
        return info

    def _route(self, name: str, args: dict[str, JsonValue]) -> JsonValue:
        body = body_for(name)
        if self._channel is not None:
            return _from_reply(name, self._channel.tool(name, args, body=body))
        if self._broker is None or self._spans is None:
            raise ToolError(name, "no tool handler serves this trial")
        parent = None
        if self._tracer is not None:
            current = self._tracer.current()
            if current is not None:
                parent = current.span_id
        self._calls += 1
        reply = self._broker.request(
            ToolRequestMessage(id=f"t{self._calls}", tool=name, args=args, parent_span_id=parent),
            self._spans,
        )
        if reply.action == "execute":
            value, error = run_tool_body(body, name, args)
            reply = self._broker.complete(reply.id, value, error, self._spans)
        return _from_reply(name, reply)


def _from_reply(name: str, reply: ToolReplyMessage) -> JsonValue:
    """The tool result the agent sees."""
    if reply.action == "block":
        raise ToolBlockedError(name, reply.error or "blocked", reply.policy_id)
    if reply.action == "execute":
        raise ToolError(name, f"tool '{name}' was left for the runner to execute")
    if reply.error is not None:
        raise ToolError(name, reply.error)
    return reply.value
