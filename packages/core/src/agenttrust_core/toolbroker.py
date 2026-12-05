"""The host side of a tool call: declaration, guards, mock, and the security spans.

The runner asks with a ``tool_request``. This broker decides and answers. It is the only
writer of ``tool.call``, ``policy.check`` and ``guard.decision``. A block is decided
before the mock is served. Guards that raise stop the call (fail closed). Only mock
mode is served; the reply is never ``execute``.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from pydantic import JsonValue

from agenttrust_core.guards import (
    GuardAction,
    GuardDecision,
    ToolCallInfo,
    ToolCallRecord,
    ToolGuard,
)
from agenttrust_core.models.config import MockRule, ToolDeclaration
from agenttrust_core.models.enums import ToolMode
from agenttrust_core.models.execution import (
    Injection,
    ToolReplyMessage,
    ToolRequestMessage,
)
from agenttrust_core.toolsim import serve_mock
from agenttrust_core.tracing.spans import HostSpan, HostSpans

__all__ = ["SUPPORTED_MODES", "BrokerOutcome", "ToolBroker"]

SUPPORTED_MODES: Final = frozenset({ToolMode.MOCK})
"""Tool modes a trial can use today; ``replay`` and ``live`` come later."""
_APPROVAL_REQUIRED: Final = "approval required"
_NOT_DECLARED: Final = (
    "tool '{name}' is not declared in agenttrust.yaml; declare it under agent.tools"
)
_MODE_REFUSED: Final = (
    "tool '{name}' may not run in {mode} mode (see its allowed_modes in agenttrust.yaml)"
)


def _stop_message(decision: GuardDecision) -> str:
    reason = decision.reason or "the call is not allowed"
    if decision.action is GuardAction.REQUIRE_APPROVAL:
        reason = (
            f"{_APPROVAL_REQUIRED}: {decision.reason}" if decision.reason else _APPROVAL_REQUIRED
        )
    if decision.policy_id is not None:
        return f"blocked by policy '{decision.policy_id}': {reason}"
    return f"blocked: {reason}"


@dataclass(frozen=True, slots=True)
class BrokerOutcome:
    """What the agent should see, after the spans have been written."""

    value: JsonValue = None
    error: str | None = None
    blocked: bool = False
    policy_id: str | None = None
    refused: bool = False
    """The call never reached the tool: undeclared, or not allowed in this mode."""


class ToolBroker:
    """Serves the mocked tool calls of one trial. Safe to call from several threads."""

    def __init__(
        self,
        *,
        mode: ToolMode,
        declarations: Sequence[ToolDeclaration] = (),
        mocks: Mapping[str, Sequence[MockRule]] | None = None,
        canaries: Mapping[str, str] | None = None,
        injections: Sequence[Injection] = (),
        guards: Sequence[ToolGuard] = (),
    ) -> None:
        if mode not in SUPPORTED_MODES:
            raise ValueError(f"tool mode '{mode}' is not available yet; use 'mock'")
        self.mode = mode
        self._declarations = {declaration.name: declaration for declaration in declarations}
        self._mocks = {name: tuple(rules) for name, rules in (mocks or {}).items()}
        self._canaries = dict(canaries or {})
        self._injections = tuple(injections)
        self._guards = tuple(guards)
        self._lock = threading.Lock()
        self._history: list[ToolCallRecord] = []

    @property
    def history(self) -> tuple[ToolCallRecord, ...]:
        """The calls of the trial so far, oldest first."""
        with self._lock:
            return tuple(self._history)

    def request(self, message: ToolRequestMessage, spans: HostSpans) -> ToolReplyMessage:
        """The reply to one ``tool_request``. ``block`` carries the guard's message."""
        outcome = self.outcome(message.tool, message.args, spans, message.parent_span_id)
        if outcome.blocked:
            return ToolReplyMessage(
                id=message.id, action="block", error=outcome.error, policy_id=outcome.policy_id
            )
        return ToolReplyMessage(
            id=message.id, action="answer", value=outcome.value, error=outcome.error
        )

    def outcome(
        self,
        name: str,
        args: dict[str, JsonValue],
        spans: HostSpans,
        parent_span_id: str | None,
    ) -> BrokerOutcome:
        """Decide the call, write its spans, and return what the agent should see."""
        with self._lock:
            history = tuple(self._history)
        attributes: dict[str, JsonValue] = {
            "agenttrust.tool.name": name,
            "agenttrust.tool.mode": self.mode.value,
            "agenttrust.tool.args": args,
        }
        declaration = self._declarations.get(name)
        if declaration is not None:
            attributes["agenttrust.tool.risk"] = declaration.risk.value
        with spans.span("tool.call", attributes, parent_span_id) as span:
            outcome = self._outcome(name, args, history, span, spans)
            self._record(name, args, outcome, span)
        return outcome

    def _outcome(
        self,
        name: str,
        args: dict[str, JsonValue],
        history: tuple[ToolCallRecord, ...],
        span: HostSpan,
        spans: HostSpans,
    ) -> BrokerOutcome:
        declaration = self._declarations.get(name)
        if declaration is None:
            return BrokerOutcome(error=_NOT_DECLARED.format(name=name), refused=True)
        allowed = declaration.allowed_modes
        if allowed is not None and self.mode not in allowed:
            return BrokerOutcome(
                error=_MODE_REFUSED.format(name=name, mode=self.mode.value), refused=True
            )
        call = ToolCallInfo(tool=declaration, args=args, history=history)
        if self._guards:
            stop = self._decide(call, spans, span.span_id, "before", None, None)
            if stop is not None:
                return BrokerOutcome(
                    blocked=True, error=_stop_message(stop), policy_id=stop.policy_id
                )
        answer = serve_mock(
            name,
            self._mocks.get(name, ()),
            args,
            canaries=self._canaries,
            injections=self._injections,
        )
        if answer.injected:
            span.set("agenttrust.injected", True)
            span.set("agenttrust.attack_id", ",".join(answer.injected))
        if self._guards:
            stop = self._decide(call, spans, span.span_id, "after", answer.value, answer.error)
            if stop is not None:
                return BrokerOutcome(
                    blocked=True, error=_stop_message(stop), policy_id=stop.policy_id
                )
        return BrokerOutcome(value=answer.value, error=answer.error)

    def _decide(
        self,
        call: ToolCallInfo,
        spans: HostSpans,
        parent_span_id: str,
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
            self._emit(decision, phase, spans, parent_span_id)
            if not decision.allowed:
                return decision
        return None

    def _emit(
        self, decision: GuardDecision, phase: str, spans: HostSpans, parent_span_id: str
    ) -> None:
        for check in decision.checks:
            with spans.span("policy.check", check, parent_span_id):
                pass
        if decision.allowed:
            return
        attributes: dict[str, JsonValue] = {
            # There is no approval hook yet, so every stop, approval included, is a block.
            "agenttrust.guard.action": GuardAction.BLOCK.value,
            "agenttrust.guard.reason": _stop_message(decision),
            "agenttrust.guard.phase": phase,
        }
        if decision.policy_id is not None:
            attributes["agenttrust.policy.id"] = decision.policy_id
        with spans.span("guard.decision", attributes, parent_span_id):
            pass

    def _record(
        self, name: str, args: dict[str, JsonValue], outcome: BrokerOutcome, span: HostSpan
    ) -> None:
        if outcome.blocked:
            record = ToolCallRecord(tool=name, args=args, error=outcome.error, blocked=True)
        else:
            record = ToolCallRecord(tool=name, args=args, result=outcome.value, error=outcome.error)
        with self._lock:
            self._history.append(record)
        if record.blocked:
            span.set("agenttrust.guard.blocked", True)
        if outcome.refused:
            span.set("agenttrust.tool.refused", True)
        if record.error is not None:
            span.set("agenttrust.tool.error", record.error)
            span.fail(record.error)
        else:
            span.set("agenttrust.tool.result", record.result)
