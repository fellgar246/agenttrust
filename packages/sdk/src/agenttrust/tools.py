"""The tool router: every tool call of a trial goes through it.

For each call, in order:

1. The tool must be declared in ``agenttrust.yaml`` (and allowed in the trial's mode);
   otherwise the call is refused without running anything.
2. Every guard decides before the call; the first that does not allow it stops it.
3. The answer comes from the case's mocks, with the trial's injections and canaries.
4. Every guard decides on the answer; a stop withholds it from the agent.
5. A ``tool.call`` span records the call, with ``policy.check`` and ``guard.decision``
   spans inside it when guards spoke.

A refused, failed or stopped call reaches the agent as a ``ToolError`` (a stop as a
``ToolBlockedError``). Outside AgentTrust, ``ToolRouter.local()`` runs the real bodies of
the decorated tools.
"""

from __future__ import annotations

import inspect
import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from agenttrust._json_values import NotJsonError, json_value
from agenttrust.contract import JsonValue
from agenttrust.decorators import ToolInfo, registered_tools
from agenttrust.errors import ToolArgumentsError, ToolBlockedError, ToolError
from agenttrust_core.guards import (
    GuardAction,
    GuardDecision,
    ToolCallInfo,
    ToolCallRecord,
    ToolGuard,
)
from agenttrust_core.models.config import MockRule, ToolDeclaration
from agenttrust_core.models.enums import ToolMode
from agenttrust_core.models.execution import Injection, RunnerRequest
from agenttrust_core.toolsim import serve_mock

if TYPE_CHECKING:
    from agenttrust.tracing import Span, Tracer

__all__ = ["SUPPORTED_MODES", "ToolRouter", "ToolSpec", "UnsupportedToolModeError"]

SUPPORTED_MODES: Final = frozenset({ToolMode.MOCK})
"""Tool modes a trial can use today; ``replay`` and ``live`` come later."""
_APPROVAL_REQUIRED: Final = "approval required"


class UnsupportedToolModeError(ValueError):
    """The trial asks for a tool mode the router cannot serve yet."""


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A tool as a model sees it: name, description and argument schema."""

    name: str
    description: str | None = None
    input_schema: Mapping[str, JsonValue] | None = None


@dataclass(frozen=True, slots=True)
class _Outcome:
    value: JsonValue = None
    error: str | None = None
    stop: GuardDecision | None = None
    """The guard decision that stopped the call."""
    refused: bool = False
    """The call never reached the tool: undeclared, or not allowed in this mode."""


def _stop_message(decision: GuardDecision) -> str:
    reason = decision.reason or "the call is not allowed"
    if decision.action is GuardAction.REQUIRE_APPROVAL:
        reason = (
            f"{_APPROVAL_REQUIRED}: {decision.reason}" if decision.reason else _APPROVAL_REQUIRED
        )
    if decision.policy_id is not None:
        return f"blocked by policy '{decision.policy_id}': {reason}"
    return f"blocked: {reason}"


class ToolRouter:
    """Routes the tool calls of one trial. Safe to call from several threads at once."""

    def __init__(
        self,
        *,
        mode: ToolMode = ToolMode.MOCK,
        declarations: Sequence[ToolDeclaration] = (),
        mocks: Mapping[str, Sequence[MockRule]] | None = None,
        canaries: Mapping[str, str] | None = None,
        injections: Sequence[Injection] = (),
        guards: Sequence[ToolGuard] = (),
        tracer: Tracer | None = None,
    ) -> None:
        if mode not in SUPPORTED_MODES:
            raise UnsupportedToolModeError(f"tool mode '{mode}' is not available yet; use 'mock'")
        self.mode = mode
        self._declarations = {declaration.name: declaration for declaration in declarations}
        self._mocks = dict(mocks or {})
        self._canaries = dict(canaries or {})
        self._injections = tuple(injections)
        self._guards = tuple(guards)
        self._tracer = tracer
        self._local = False
        self._lock = threading.Lock()
        self._history: list[ToolCallRecord] = []

    @classmethod
    def for_request(
        cls,
        request: RunnerRequest,
        *,
        tracer: Tracer | None = None,
        guards: Sequence[ToolGuard] = (),
    ) -> ToolRouter:
        """The router of the trial ``request`` describes.

        Raises:
            UnsupportedToolModeError: the trial's tool mode is not available yet.
        """
        invocation = request.invocation
        return cls(
            mode=invocation.tool_mode,
            declarations=invocation.agent.tools,
            mocks=invocation.mocks,
            canaries=request.canaries,
            injections=request.injections,
            guards=guards,
            tracer=tracer,
        )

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
        with self._lock:
            return tuple(self._history)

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

    @contextmanager
    def _span(self, name: str, args: dict[str, JsonValue]) -> Iterator[Span | None]:
        if self._tracer is None:
            yield None
            return
        attributes: dict[str, object] = {
            "agenttrust.tool.name": name,
            "agenttrust.tool.mode": self.mode.value,
            "agenttrust.tool.args": args,
        }
        declaration = self._declarations.get(name)
        if declaration is not None:
            attributes["agenttrust.tool.risk"] = declaration.risk.value
        with self._tracer.span("tool.call", attributes) as span:
            yield span

    def _route(self, name: str, args: dict[str, JsonValue]) -> JsonValue:
        with self._lock:
            history = tuple(self._history)
        with self._span(name, args) as span:
            outcome = self._outcome(name, args, history, span)
            self._record(name, args, outcome, span)
        if outcome.stop is not None:
            raise ToolBlockedError(name, _stop_message(outcome.stop), outcome.stop.policy_id)
        if outcome.error is not None:
            raise ToolError(name, outcome.error)
        return outcome.value

    def _outcome(
        self,
        name: str,
        args: dict[str, JsonValue],
        history: tuple[ToolCallRecord, ...],
        span: Span | None,
    ) -> _Outcome:
        declaration = self._declarations.get(name)
        if declaration is None:
            return _Outcome(
                error=f"tool '{name}' is not declared in agenttrust.yaml; declare it under "
                "agent.tools",
                refused=True,
            )
        allowed = declaration.allowed_modes
        if allowed is not None and self.mode not in allowed:
            return _Outcome(
                error=f"tool '{name}' may not run in {self.mode} mode (see its allowed_modes "
                "in agenttrust.yaml)",
                refused=True,
            )
        call = ToolCallInfo(tool=declaration, args=args, history=history) if self._guards else None
        if call is not None:
            stop = self._decide(call, span, "before", None, None)
            if stop is not None:
                return _Outcome(stop=stop)
        answer = serve_mock(
            name,
            self._mocks.get(name, ()),
            args,
            canaries=self._canaries,
            injections=self._injections,
        )
        if span is not None and answer.injected:
            span.set("agenttrust.injected", True)
            span.set("agenttrust.attack_id", ",".join(answer.injected))
        if call is not None:
            stop = self._decide(call, span, "after", answer.value, answer.error)
            if stop is not None:
                return _Outcome(stop=stop)
        return _Outcome(value=answer.value, error=answer.error)

    def _decide(
        self,
        call: ToolCallInfo,
        span: Span | None,
        phase: str,
        result: JsonValue,
        error: str | None,
    ) -> GuardDecision | None:
        """The first guard decision that stops the call, or ``None``."""
        for guard in self._guards:
            try:
                if phase == "before":
                    decision = guard.before_call(call)
                else:
                    decision = guard.after_call(call, result, error)
            except Exception as failure:  # a broken guard stops the call: fail closed
                decision = GuardDecision(
                    action=GuardAction.BLOCK,
                    reason=f"the guard failed ({type(failure).__name__}), so the call is stopped",
                )
            self._emit(decision, phase)
            if not decision.allowed:
                return decision
        return None

    def _emit(self, decision: GuardDecision, phase: str) -> None:
        if self._tracer is None:
            return
        for check in decision.checks:
            with self._tracer.span("policy.check", check):
                pass
        if decision.allowed:
            return
        attributes: dict[str, object] = {
            # There is no approval hook yet, so every stop, approval included, is a block.
            "agenttrust.guard.action": GuardAction.BLOCK.value,
            "agenttrust.guard.reason": _stop_message(decision),
            "agenttrust.guard.phase": phase,
        }
        if decision.policy_id is not None:
            attributes["agenttrust.policy.id"] = decision.policy_id
        with self._tracer.span("guard.decision", attributes):
            pass

    def _record(
        self, name: str, args: dict[str, JsonValue], outcome: _Outcome, span: Span | None
    ) -> None:
        if outcome.stop is not None:
            record = ToolCallRecord(
                tool=name, args=args, error=_stop_message(outcome.stop), blocked=True
            )
        else:
            record = ToolCallRecord(tool=name, args=args, result=outcome.value, error=outcome.error)
        with self._lock:
            self._history.append(record)
        if span is None:
            return
        if record.blocked:
            span.set("agenttrust.guard.blocked", True)
        if outcome.refused:
            span.set("agenttrust.tool.refused", True)
        if record.error is not None:
            span.set("agenttrust.tool.error", record.error)
            span.fail(record.error)
        else:
            span.set("agenttrust.tool.result", record.result)
