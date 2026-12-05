"""The tool router: every tool call of a trial goes through it.

Inside a sandbox the router asks the host (``tool_request``) and turns the reply into
the tool result. The host checks the declaration, runs the guards and serves the mock.
In-process, without a host, the same broker runs here so tests can call tools directly;
its spans are still host spans. Outside AgentTrust, ``ToolRouter.local()`` runs the
real bodies of the decorated tools.

A refused, failed or stopped call reaches the agent as a ``ToolError`` (a stop as a
``ToolBlockedError``).
"""

from __future__ import annotations

import inspect
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Protocol

from agenttrust._json_values import NotJsonError, json_value
from agenttrust.contract import JsonValue
from agenttrust.decorators import ToolInfo, registered_tools
from agenttrust.errors import ProtocolViolation, ToolArgumentsError, ToolBlockedError, ToolError
from agenttrust_core.guards import ToolCallRecord, ToolGuard
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.enums import ToolMode
from agenttrust_core.models.execution import Injection, RunnerRequest, ToolReplyMessage
from agenttrust_core.toolbroker import SUPPORTED_MODES, ToolBroker
from agenttrust_core.tracing.spans import HostSpans

if TYPE_CHECKING:
    from agenttrust.tracing import Tracer


class _ToolChannel(Protocol):
    """The runner's channel to the host, as the router uses it."""

    def tool(self, name: str, args: dict[str, JsonValue]) -> ToolReplyMessage:
        """Send a ``tool_request`` and return the host's reply."""
        ...


__all__ = ["SUPPORTED_MODES", "ToolRouter", "ToolSpec", "UnsupportedToolModeError"]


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
            raise UnsupportedToolModeError(f"tool mode '{mode}' is not available yet; use 'mock'")
        self.mode = mode
        self._declarations = {declaration.name: declaration for declaration in declarations}
        self._tracer = tracer
        self._local = False
        self._broker: ToolBroker | None = None
        self._spans: HostSpans | None = None
        self._channel: _ToolChannel | None = None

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
        """An in-process router. The host's broker serves the trial's mocks and guards.

        Raises:
            UnsupportedToolModeError: the trial's tool mode is not available yet.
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
        if self._channel is not None:
            return _from_reply(name, self._channel.tool(name, args))
        if self._broker is None or self._spans is None:
            raise ToolError(name, "no tool handler serves this trial")
        parent = None
        if self._tracer is not None:
            current = self._tracer.current()
            if current is not None:
                parent = current.span_id
        outcome = self._broker.outcome(name, args, self._spans, parent)
        if outcome.blocked:
            raise ToolBlockedError(name, outcome.error or "blocked", outcome.policy_id)
        if outcome.error is not None:
            raise ToolError(name, outcome.error)
        return outcome.value


def _from_reply(name: str, reply: ToolReplyMessage) -> JsonValue:
    """The tool result the agent sees. ``execute`` never returns: the channel refuses it."""
    if reply.action == "block":
        raise ToolBlockedError(name, reply.error or "blocked", reply.policy_id)
    if reply.action == "execute":
        raise ProtocolViolation(f"the host asked the runner to execute tool '{name}'")
    if reply.error is not None:
        raise ToolError(name, reply.error)
    return reply.value
