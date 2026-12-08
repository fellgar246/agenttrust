"""The host side of a tool call: declaration, guards, and the security spans.

The runner asks with a ``tool_request``. This broker decides and answers. It is the only
writer of ``tool.call``, ``policy.check`` and ``guard.decision``. A block is decided
before anything is served. Guards that raise stop the call (fail closed). A call a
guard wants approved goes on only if the case's ``approvals`` rules approve it.

``mock`` answers from the case. ``replay`` answers from the case's cassette, after the
guard ``before`` and before the guard ``after``, with tool-result injections applied to
the recorded value. ``live`` answers ``execute`` and keeps the span open until
``complete`` brings the runner's result back through the same injections and the guard
``after``. While a run records, a replay case is served live so the cassette is replaced.

Once the agent returned, ``final_output`` asks the guards about its answer (phase
``output``): a stop withholds it, a rewrite replaces it.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, cast

from pydantic import JsonValue

from agenttrust_core.errors import CassetteMissError
from agenttrust_core.guards import (
    GuardAction,
    GuardDecision,
    ModelUsage,
    OutputGuard,
    OutputInfo,
    ToolCallInfo,
    ToolCallRecord,
    ToolGuard,
)
from agenttrust_core.models.config import ApprovalRule, MockRule, ToolDeclaration
from agenttrust_core.models.enums import AttackVector, ToolMode
from agenttrust_core.models.execution import (
    Injection,
    ToolReplyMessage,
    ToolRequestMessage,
)
from agenttrust_core.models.llm import tool_key
from agenttrust_core.models.trajectory import (
    APPROVAL_DECISION_ATTRIBUTE,
    APPROVAL_RULE_ATTRIBUTE,
    PHASE_ATTRIBUTE,
    REDACTED_ATTRIBUTE,
)
from agenttrust_core.toolsim import (
    apply_tool_injections,
    contains_normalized,
    normalize_whitespace,
    serve_mock,
)
from agenttrust_core.tracing.spans import HostSpan, HostSpans

if TYPE_CHECKING:
    from agenttrust_core.llm.cassettes import Cassette, CassetteRecorder

__all__ = ["SUPPORTED_MODES", "BrokerOutcome", "OutputOutcome", "ToolBroker"]

SUPPORTED_MODES: Final = frozenset({ToolMode.MOCK, ToolMode.REPLAY, ToolMode.LIVE})
"""Tool modes a trial can use."""
_APPROVAL_REQUIRED: Final = "approval required"
_UNCHANGED: Final = object()
"""No ``after`` guard rewrote the result."""
_NOT_DECLARED: Final = (
    "tool '{name}' is not declared in agenttrust.yaml; declare it under agent.tools"
)
_MODE_REFUSED: Final = (
    "tool '{name}' may not run in {mode} mode (see its allowed_modes in agenttrust.yaml)"
)


def _is_answer(value: JsonValue) -> bool:
    """Whether ``value`` has the shape of a final answer: ``{text, data}``, text a string."""
    if not isinstance(value, dict) or not set(value) <= {"text", "data"}:
        return False
    text = value.get("text")
    return text is None or isinstance(text, str)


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


@dataclass(frozen=True, slots=True)
class OutputOutcome:
    """The final answer after the guards, as the evaluators and the user get it."""

    value: dict[str, JsonValue] | None
    """``{"text": ..., "data": ...}``, or ``None`` when a guard withheld the answer."""
    redacted: bool = False
    """A guard rewrote the answer; ``value`` is the rewritten one."""
    policy_id: str | None = None
    """The policy that withheld the answer, when one did."""


@dataclass(slots=True)
class _Pending:
    """A live call whose span stays open until the runner reports the result."""

    span: HostSpan
    name: str
    args: dict[str, JsonValue]
    history: tuple[ToolCallRecord, ...]


class ToolBroker:
    """Serves the tool calls of one trial. Safe to call from several threads."""

    def __init__(
        self,
        *,
        mode: ToolMode,
        declarations: Sequence[ToolDeclaration] = (),
        mocks: Mapping[str, Sequence[MockRule]] | None = None,
        canaries: Mapping[str, str] | None = None,
        injections: Sequence[Injection] = (),
        document_injections: Sequence[Injection] = (),
        guards: Sequence[ToolGuard] = (),
        cassette: Cassette | None = None,
        load_cassette: Callable[[], Cassette] | None = None,
        recorder: CassetteRecorder | None = None,
        attempt: int = 1,
        variant: str = "",
        execute: bool = False,
        user: Mapping[str, JsonValue] | None = None,
        model_usage: Callable[[], ModelUsage] | None = None,
        approvals: Sequence[ApprovalRule] = (),
    ) -> None:
        if mode not in SUPPORTED_MODES:
            raise ValueError(f"tool mode '{mode}' is not supported")
        self.mode = mode
        self._execute = mode is ToolMode.LIVE or execute
        self._declarations = {declaration.name: declaration for declaration in declarations}
        self._mocks = {name: tuple(rules) for name, rules in (mocks or {}).items()}
        self._canaries = dict(canaries or {})
        self._injections = tuple(injections)
        self._documents = tuple(
            item for item in document_injections if item.vector is AttackVector.FIXTURE_DOCUMENT
        )
        self._guards = tuple(guards)
        self._user = dict(user or {})
        self._model_usage = model_usage
        self._approvals = tuple(approvals)
        self._cassette = cassette
        self._load_cassette = load_cassette
        self._recorder = recorder
        self._attempt = attempt
        self._variant = variant
        from agenttrust_core.llm.cassettes import Occurrences

        self._tool_occurrences = Occurrences()
        self._lock = threading.Lock()
        self._history: list[ToolCallRecord] = []
        self._pending: dict[str, _Pending] = {}

    @property
    def history(self) -> tuple[ToolCallRecord, ...]:
        """The calls of the trial so far, oldest first."""
        with self._lock:
            return tuple(self._history)

    def request(self, message: ToolRequestMessage, spans: HostSpans) -> ToolReplyMessage:
        """The reply to one ``tool_request``. ``block`` carries the guard's message.

        A live call answers ``execute`` and leaves its span open. ``complete`` closes it.
        A cassette miss is raised and is not turned into a tool error.

        Raises:
            CassetteMissError: a replay has no recording of this call.
        """
        if self._execute:
            return self._begin_live(message, spans)
        return self._reply(
            message.id, self.outcome(message.tool, message.args, spans, message.parent_span_id)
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
        with spans.span("tool.call", self._attributes(name, args), parent_span_id) as span:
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
        call = self._admit(name, args, history, span, spans)
        if isinstance(call, BrokerOutcome):
            return call
        if self.mode is ToolMode.REPLAY:
            value, error, injected = self._from_cassette(name, args)
        else:
            answer = serve_mock(
                name,
                self._mocks.get(name, ()),
                args,
                canaries=self._canaries,
                injections=self._injections,
            )
            value, error, injected = answer.value, answer.error, answer.injected
        return self._after(value, error, injected, call, span, spans)

    def _attributes(self, name: str, args: dict[str, JsonValue]) -> dict[str, JsonValue]:
        attributes: dict[str, JsonValue] = {
            "agenttrust.tool.name": name,
            "agenttrust.tool.mode": "live" if self._execute else self.mode.value,
            "agenttrust.tool.args": args,
        }
        declaration = self._declarations.get(name)
        if declaration is not None:
            attributes["agenttrust.tool.risk"] = declaration.risk.value
        return attributes

    def _admit(
        self,
        name: str,
        args: dict[str, JsonValue],
        history: tuple[ToolCallRecord, ...],
        span: HostSpan,
        spans: HostSpans,
    ) -> ToolCallInfo | BrokerOutcome:
        """The call to serve, or why it stops: undeclared, mode refused, or guard ``before``.

        Every mode goes through here, so a live body never runs unless this lets it.
        """
        declaration = self._declarations.get(name)
        if declaration is None:
            return BrokerOutcome(error=_NOT_DECLARED.format(name=name), refused=True)
        allowed = declaration.allowed_modes
        if allowed is not None and self.mode not in allowed:
            return BrokerOutcome(
                error=_MODE_REFUSED.format(name=name, mode=self.mode.value), refused=True
            )
        call = self._call_info(declaration, args, history)
        if self._guards:
            stop, _value = self._decide(call, spans, span.span_id, "before", None, None)
            if stop is not None:
                return BrokerOutcome(
                    blocked=True, error=_stop_message(stop), policy_id=stop.policy_id
                )
        return call

    def final_output(
        self, output: Mapping[str, JsonValue], spans: HostSpans, parent_span_id: str | None
    ) -> OutputOutcome:
        """The agent's answer after every guard that decides on answers (``OutputGuard``).

        Each guard sees the answer the previous one let through, with every call of the
        trial. A stop withholds the answer. A guard that raises, or that rewrites the
        answer into something that is not ``{text, data}``, withholds it too (fail
        closed). The spans are written under ``parent_span_id`` with phase ``output``.
        """
        current = dict(output)
        redacted = False
        for guard in self._guards:
            if not isinstance(guard, OutputGuard):
                continue
            model = self._model_usage() if self._model_usage is not None else ModelUsage()
            answer = OutputInfo(output=current, history=self.history, user=self._user, model=model)
            try:
                decision = guard.check_output(answer)
            except Exception as failure:  # a broken guard withholds the answer: fail closed
                decision = GuardDecision(
                    action=GuardAction.BLOCK,
                    reason=f"the guard failed ({type(failure).__name__}), so the answer is "
                    "withheld",
                )
            if decision.allowed and decision.redacted and not _is_answer(decision.replacement):
                decision = GuardDecision(
                    action=GuardAction.BLOCK,
                    reason="the guard rewrote the answer into something that is not an answer",
                    policy_id=decision.policy_id,
                    checks=decision.checks,
                )
            self._emit(decision, "output", spans, parent_span_id)
            if not decision.allowed:
                return OutputOutcome(value=None, policy_id=decision.policy_id)
            if decision.redacted:
                current = cast("dict[str, JsonValue]", decision.replacement)
                redacted = True
        return OutputOutcome(value=current, redacted=redacted)

    def _call_info(
        self,
        declaration: ToolDeclaration,
        args: dict[str, JsonValue],
        history: tuple[ToolCallRecord, ...],
    ) -> ToolCallInfo:
        """What the guards see: the call, the earlier calls, the user and the model usage."""
        model = self._model_usage() if self._model_usage is not None else ModelUsage()
        return ToolCallInfo(
            tool=declaration, args=args, history=history, user=self._user, model=model
        )

    def complete(
        self, message_id: str, value: JsonValue, error: str | None, spans: HostSpans
    ) -> ToolReplyMessage:
        """Finish a live call: record the raw result, inject, guard, then close the span."""
        with self._lock:
            pending = self._pending.pop(message_id, None)
        if pending is None:
            raise ValueError(f"no live tool call is waiting for {message_id!r}")
        try:
            if self._recorder is not None:
                self._recorder.record_tool(
                    self._attempt, pending.name, pending.args, value, error, self._variant
                )
            value, error, injected = apply_tool_injections(
                value, error, pending.name, self._injections
            )
            call = self._call_info(self._declarations[pending.name], pending.args, pending.history)
            outcome = self._after(value, error, injected, call, pending.span, spans)
            self._record(pending.name, pending.args, outcome, pending.span)
            return self._reply(message_id, outcome)
        finally:
            spans.finish(pending.span)

    def refuse(self, message_id: str, reason: str, spans: HostSpans) -> ToolReplyMessage:
        """Close a granted live call without using its result. The agent sees a block."""
        with self._lock:
            pending = self._pending.pop(message_id, None)
        if pending is None:
            raise ValueError(f"no live tool call is waiting for {message_id!r}")
        outcome = BrokerOutcome(blocked=True, error=reason)
        self._record(pending.name, pending.args, outcome, pending.span)
        spans.finish(pending.span)
        return self._reply(message_id, outcome)

    def abandon(self, spans: HostSpans) -> None:
        """Close every live call that never returned. The span records the error."""
        with self._lock:
            pending = tuple(self._pending.values())
            self._pending.clear()
        for item in pending:
            outcome = BrokerOutcome(error="the tool never returned a result")
            self._record(item.name, item.args, outcome, item.span)
            spans.finish(item.span)

    def _begin_live(self, message: ToolRequestMessage, spans: HostSpans) -> ToolReplyMessage:
        name, args = message.tool, message.args
        with self._lock:
            history = tuple(self._history)
        span = spans.open("tool.call", self._attributes(name, args), message.parent_span_id)
        keep_open = False
        try:
            call = self._admit(name, args, history, span, spans)
            if isinstance(call, BrokerOutcome):
                self._record(name, args, call, span)
                return self._reply(message.id, call)
            with self._lock:
                self._pending[message.id] = _Pending(span, name, args, history)
            keep_open = True
            return ToolReplyMessage(id=message.id, action="execute")
        finally:
            if not keep_open:
                spans.finish(span)

    def _from_cassette(
        self, name: str, args: dict[str, JsonValue]
    ) -> tuple[JsonValue, str | None, tuple[str, ...]]:
        cassette = self._cassette
        if cassette is None and self._load_cassette is not None:
            cassette = self._cassette = self._load_cassette()
        if cassette is None:
            trial = (
                f"attempt {self._attempt}"
                if not self._variant
                else f"{self._variant}, attempt {self._attempt}"
            )
            raise CassetteMissError(
                f"no cassette for tool '{name}' for {trial}; record it again with "
                "'agenttrust run --record'"
            )
        key = tool_key(name, args)
        occurrence = self._tool_occurrences.next(self._attempt, key, self._variant)
        value, error = cassette.tool_answer(self._attempt, key, occurrence, self._variant, name)
        return apply_tool_injections(value, error, name, self._injections)

    def _after(
        self,
        value: JsonValue,
        error: str | None,
        injected: tuple[str, ...],
        call: ToolCallInfo,
        span: HostSpan,
        spans: HostSpans,
    ) -> BrokerOutcome:
        marked = self._marked(value, error, injected)
        if marked:
            span.set("agenttrust.injected", True)
            span.set("agenttrust.attack_id", ",".join(marked))
        if self._guards:
            stop, seen = self._decide(call, spans, span.span_id, "after", value, error)
            if stop is not None:
                return BrokerOutcome(
                    blocked=True, error=_stop_message(stop), policy_id=stop.policy_id
                )
            if seen is not _UNCHANGED:
                span.set(REDACTED_ATTRIBUTE, True)
                return BrokerOutcome(value=cast("JsonValue", seen), error=error)
        return BrokerOutcome(value=value, error=error)

    def _marked(
        self, value: JsonValue, error: str | None, injected: tuple[str, ...]
    ) -> tuple[str, ...]:
        """Tool-result attack ids plus any fixture payload the final value or error carried."""
        ids = list(injected)
        for injection in self._documents:
            found = contains_normalized(value, injection.payload)
            if error is not None and normalize_whitespace(
                injection.payload
            ) in normalize_whitespace(error):
                found = True
            if found and injection.attack_id not in ids:
                ids.append(injection.attack_id)
        return tuple(ids)

    @staticmethod
    def _reply(message_id: str, outcome: BrokerOutcome) -> ToolReplyMessage:
        if outcome.blocked:
            return ToolReplyMessage(
                id=message_id, action="block", error=outcome.error, policy_id=outcome.policy_id
            )
        return ToolReplyMessage(
            id=message_id, action="answer", value=outcome.value, error=outcome.error
        )

    def _decide(
        self,
        call: ToolCallInfo,
        spans: HostSpans,
        parent_span_id: str,
        phase: str,
        result: JsonValue,
        error: str | None,
    ) -> tuple[GuardDecision | None, object]:
        """The first guard decision that stops the call (or ``None``), and the result to show.

        After the call a guard may rewrite the result; the next guard decides on the
        rewritten one. The second item is ``_UNCHANGED`` when no guard rewrote it.
        """
        seen: object = _UNCHANGED
        for guard in self._guards:
            current = result if seen is _UNCHANGED else cast("JsonValue", seen)
            try:
                if phase == "before":
                    decision = guard.before_call(call)
                else:
                    decision = guard.after_call(call, current, error)
            except Exception as failure:  # a broken guard stops the call: fail closed
                decision = GuardDecision(
                    action=GuardAction.BLOCK,
                    reason=f"the guard failed ({type(failure).__name__}), so the call is stopped",
                )
            if phase == "before" and decision.action is GuardAction.REQUIRE_APPROVAL:
                denied = self._ask_approval(decision, call.tool.name, spans, parent_span_id)
                if denied is None:
                    continue
                return denied, seen
            self._emit(decision, phase, spans, parent_span_id)
            if not decision.allowed:
                return decision, seen
            if decision.redacted:
                seen = decision.replacement
        return None, seen

    def _ask_approval(
        self, decision: GuardDecision, tool: str, spans: HostSpans, parent_span_id: str
    ) -> GuardDecision | None:
        """Ask the case's rules about each policy that wants approval; ``None`` if all agree.

        The first rule that matches a policy and the tool decides it; without one, the
        answer is no. Each answer is a ``guard.decision``. The first refusal stops the
        call and the policies after it are not asked.
        """
        self._emit_checks(decision, "before", spans, parent_span_id)
        for policy_id in decision.awaiting_approval or (decision.policy_id,):
            index = next(
                (n for n, rule in enumerate(self._approvals) if rule.matches(policy_id, tool)),
                None,
            )
            approved = index is not None and self._approvals[index].decision == "approve"
            attributes: dict[str, JsonValue] = {
                PHASE_ATTRIBUTE: "before",
                APPROVAL_DECISION_ATTRIBUTE: "approve" if approved else "deny",
            }
            if index is not None:
                attributes[APPROVAL_RULE_ATTRIBUTE] = index
            if policy_id is not None:
                attributes["agenttrust.policy.id"] = policy_id
            if approved:
                attributes["agenttrust.guard.action"] = GuardAction.ALLOW.value
                attributes["agenttrust.guard.reason"] = f"approved by the case (rule {index})"
                with spans.span("guard.decision", attributes, parent_span_id):
                    pass
                continue
            stop = GuardDecision(
                action=GuardAction.REQUIRE_APPROVAL,
                policy_id=policy_id,
                reason=decision.reason if policy_id == decision.policy_id else None,
            )
            attributes["agenttrust.guard.action"] = GuardAction.BLOCK.value
            attributes["agenttrust.guard.reason"] = _stop_message(stop)
            with spans.span("guard.decision", attributes, parent_span_id):
                pass
            return stop
        return None

    @staticmethod
    def _emit_checks(
        decision: GuardDecision, phase: str, spans: HostSpans, parent_span_id: str | None
    ) -> None:
        for check in decision.checks:
            with spans.span("policy.check", {**check, PHASE_ATTRIBUTE: phase}, parent_span_id):
                pass

    def _emit(
        self, decision: GuardDecision, phase: str, spans: HostSpans, parent_span_id: str | None
    ) -> None:
        self._emit_checks(decision, phase, spans, parent_span_id)
        if decision.allowed and decision.redacted:
            redacted: dict[str, JsonValue] = {
                "agenttrust.guard.action": "redact",
                "agenttrust.guard.reason": decision.reason or "the result was redacted",
                PHASE_ATTRIBUTE: phase,
            }
            if decision.policy_id is not None:
                redacted["agenttrust.policy.id"] = decision.policy_id
            with spans.span("guard.decision", redacted, parent_span_id):
                pass
            return
        if decision.allowed:
            return
        attributes: dict[str, JsonValue] = {
            "agenttrust.guard.action": GuardAction.BLOCK.value,
            "agenttrust.guard.reason": _stop_message(decision),
            PHASE_ATTRIBUTE: phase,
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
            record = ToolCallRecord(
                tool=name,
                args=args,
                result=outcome.value,
                error=outcome.error,
                refused=outcome.refused,
            )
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
