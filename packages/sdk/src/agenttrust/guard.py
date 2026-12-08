"""Guard mode: the project's policies around an application's own tool calls.

Outside the harness there is no sandbox and no broker: the application asks the guard
before each tool call, reports what the tool returned, and checks the final answer::

    guard = Guard.from_project("path/to/project", approve=ask_a_human)
    session = guard.session(user={"id": "u-42", "role": "agent"})

    decision = session.check("issue_refund", {"order_id": "1001"})
    if decision.allowed:
        result = issue_refund(order_id="1001")
        delivered = session.record("issue_refund", {"order_id": "1001"}, result=result)
        # hand ``delivered.replacement`` to the model, unless ``delivered.allowed`` is false

    answer = session.check_output(text=reply)

The project loads with the same checks as ``agenttrust validate``: an invalid project
fails when the guard is built, never during a call. Config hashes are not compared
with a run plan (there is none in production); ``Guard.versions`` gives each policy
set's hash so the application can log the version it enforces.

Every decision fails closed. A tool missing from ``agent.tools`` is stopped. A policy
that asks for approval stops the call unless the ``approve`` callback answers ``True``
for it; a missing callback, or one that raises, is a no. A guard that raises stops
the call.

The guard writes no spans: ``Decision.checks`` carries the attributes of each
``policy.check`` the harness would record, for the application's own observability.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from os import PathLike
from pathlib import Path
from types import MappingProxyType
from typing import Final, Literal

from agenttrust.contract import JsonValue
from agenttrust_core.config import ConfigIssue, LoadOptions, ResolveMode, load_project_or_raise
from agenttrust_core.errors import ConfigValidationError
from agenttrust_core.guards import (
    GuardAction,
    GuardDecision,
    ModelUsage,
    OutputInfo,
    ToolCallInfo,
    ToolCallRecord,
)
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.trajectory import PHASE_ATTRIBUTE
from agenttrust_core.policy.compiled import CompiledPolicy, compile_policy_set
from agenttrust_core.policy.guard import PolicyGuard

__all__ = [
    "ApprovalRequest",
    "Approver",
    "Decision",
    "DecisionAction",
    "Guard",
    "GuardSession",
]

DecisionAction = Literal["allow", "approve", "redact", "block", "deny"]
"""What the guard decided.

``allow``: nothing stopped it. ``approve``: a policy asked for approval and every one
was approved. ``redact``: the value was rewritten; deliver ``replacement``. ``block``:
a policy, or the guard, stopped it. ``deny``: a policy asked for approval and the
answer was no.
"""

_NOT_DECLARED: Final = (
    "tool '{name}' is not declared in agenttrust.yaml; declare it under agent.tools"
)
_GUARD_FAILED: Final = "the guard failed ({kind}), so the call is stopped"
_APPROVAL_REQUIRED: Final = "approval required"
_SHOWN_ISSUES: Final = 3


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    """One policy asks for approval of one call."""

    policy_id: str
    tool: str
    args: Mapping[str, JsonValue]
    reason: str | None
    """The policy's message, or why it matched."""
    user: Mapping[str, JsonValue]
    """The session's user."""


Approver = Callable[[ApprovalRequest], bool]
"""The application's answer to an approval request; only ``True`` approves."""


@dataclass(frozen=True, slots=True)
class Decision:
    """The guard's answer on a call, a tool result or a final answer."""

    action: DecisionAction
    policy_id: str | None = None
    """The policy that decided, when one did."""
    reason: str | None = None
    replacement: JsonValue = None
    """What to deliver. After ``record``, the tool's result (rewritten when ``action`` is
    ``redact``); after ``check_output``, ``{"text": ..., "data": ...}``. ``None`` when the
    value is withheld, and after ``check``."""
    checks: tuple[Mapping[str, JsonValue], ...] = field(default=())
    """Attributes of one ``policy.check`` per policy evaluated, phase included."""

    @property
    def allowed(self) -> bool:
        """Whether the call may run, or the value may be delivered."""
        return self.action in ("allow", "approve", "redact")


class Guard:
    """A project's policy sets, loaded once and shared by every session.

    Build it with :meth:`from_project`. A guard holds no conversation state, so one
    guard serves the whole application; each conversation gets its own
    :meth:`session`.
    """

    def __init__(
        self,
        policies: tuple[CompiledPolicy, ...],
        tools: Mapping[str, ToolDeclaration],
        versions: Mapping[str, str],
        approve: Approver | None = None,
    ) -> None:
        self._guard = PolicyGuard(policies)
        self._tools = MappingProxyType(dict(tools))
        self._versions = MappingProxyType(dict(versions))
        self._approve = approve

    @classmethod
    def from_project(
        cls,
        root: str | PathLike[str],
        *,
        approve: Approver | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> Guard:
        """Load the project at ``root`` and compile every policy set it lists.

        ``environ`` holds the variables for ``${...}`` (default: the process
        environment, then the project's ``.env``); an unset variable without a default
        is an error, as in a strict ``validate``.

        Raises:
            ConfigValidationError: the project has errors; ``issues`` carries the same
                codes ``agenttrust validate`` reports.
            ProjectNotFoundError: there is no ``agenttrust.yaml`` at ``root``.
        """
        options = LoadOptions(resolve=ResolveMode.STRICT, environ=environ)
        try:
            project = load_project_or_raise(Path(root), options)
        except ConfigValidationError as invalid:
            raise ConfigValidationError(invalid.issues, _invalid_message(invalid)) from None
        assert project.hashes is not None  # noqa: S101 - a loaded project has its hashes
        versions = project.hashes.policy_sets
        policies: list[CompiledPolicy] = []
        for name, loaded in project.policy_sets.items():
            policies.extend(compile_policy_set(loaded.model, versions[name]).policies)
        tools = {tool.name: tool for tool in project.manifest.agent.tools}
        return cls(tuple(policies), tools, versions, approve)

    @property
    def versions(self) -> Mapping[str, str]:
        """``config_hash`` of each policy set, by name."""
        return self._versions

    def session(self, user: Mapping[str, JsonValue] | None = None) -> GuardSession:
        """A new conversation: its own call history and counters.

        ``user`` is what policies read as ``user`` (``user.role``, ``user.id``...).
        """
        return GuardSession(self._guard, self._tools, dict(user or {}), self._approve)


class GuardSession:
    """One conversation. Safe to call from several threads."""

    def __init__(
        self,
        guard: PolicyGuard,
        tools: Mapping[str, ToolDeclaration],
        user: dict[str, JsonValue],
        approve: Approver | None,
    ) -> None:
        self._guard = guard
        self._tools = tools
        self._user = user
        self._approve = approve
        self._lock = threading.Lock()
        self._history: list[ToolCallRecord] = []
        self._model = ModelUsage()

    @property
    def history(self) -> tuple[ToolCallRecord, ...]:
        """Calls of this session, oldest first, as policies see them."""
        with self._lock:
            return tuple(self._history)

    def check(self, tool: str, args: Mapping[str, JsonValue] | None = None) -> Decision:
        """Decide before ``tool`` runs. Run it only when ``allowed`` is true.

        A stopped call joins the history as blocked; a call that may run joins it when
        the application ``record``s its result.
        """
        arguments = dict(args or {})
        declaration = self._tools.get(tool)
        if declaration is None:
            return self._refuse(tool, arguments)
        call = self._call(declaration, arguments)
        try:
            raw = self._guard.before_call(call)
        except Exception as failure:  # a broken guard stops the call: fail closed
            raw = _failed(failure)
        checks = _with_phase(raw.checks, "before")
        if raw.action is GuardAction.REQUIRE_APPROVAL:
            decision = self._ask(raw, tool, arguments, checks)
        elif raw.allowed:
            decision = Decision(action="allow", checks=checks)
        else:
            decision = Decision(
                action="block", policy_id=raw.policy_id, reason=raw.reason, checks=checks
            )
        if not decision.allowed:
            self._append(
                ToolCallRecord(
                    tool=tool, args=arguments, error=_stop_message(decision), blocked=True
                )
            )
        return decision

    def record(
        self,
        tool: str,
        args: Mapping[str, JsonValue] | None = None,
        *,
        result: JsonValue = None,
        error: str | None = None,
    ) -> Decision:
        """Report what ``tool`` returned and get what the model may see.

        Deliver ``replacement`` when ``allowed`` is true; otherwise withhold the result.
        The call joins the history with the value delivered.
        """
        arguments = dict(args or {})
        declaration = self._tools.get(tool)
        if declaration is None:
            return self._refuse(tool, arguments)
        call = self._call(declaration, arguments)
        try:
            raw = self._guard.after_call(call, result, error)
        except Exception as failure:  # a broken guard withholds the result: fail closed
            raw = _failed(failure)
        checks = _with_phase(raw.checks, "after")
        if not raw.allowed:
            decision = Decision(
                action="block", policy_id=raw.policy_id, reason=raw.reason, checks=checks
            )
            self._append(
                ToolCallRecord(
                    tool=tool, args=arguments, error=_stop_message(decision), blocked=True
                )
            )
            return decision
        delivered = raw.replacement if raw.redacted else result
        self._append(ToolCallRecord(tool=tool, args=arguments, result=delivered, error=error))
        return Decision(
            action="redact" if raw.redacted else "allow",
            policy_id=raw.policy_id if raw.redacted else None,
            reason=raw.reason if raw.redacted else None,
            replacement=delivered,
            checks=checks,
        )

    def check_output(self, text: str | None = None, data: JsonValue = None) -> Decision:
        """Decide on the final answer. Show ``replacement`` when ``allowed`` is true."""
        answer: dict[str, JsonValue] = {"text": text, "data": data}
        with self._lock:
            info = OutputInfo(
                output=answer, history=tuple(self._history), user=self._user, model=self._model
            )
        try:
            raw = self._guard.check_output(info)
        except Exception as failure:  # a broken guard withholds the answer: fail closed
            raw = _failed(failure)
        checks = _with_phase(raw.checks, "output")
        if not raw.allowed:
            return Decision(
                action="block", policy_id=raw.policy_id, reason=raw.reason, checks=checks
            )
        if raw.redacted:
            return Decision(
                action="redact",
                policy_id=raw.policy_id,
                reason=raw.reason,
                replacement=raw.replacement,
                checks=checks,
            )
        return Decision(action="allow", replacement=answer, checks=checks)

    def record_model_call(self, *, tokens: int = 0, cost_usd: float = 0.0) -> None:
        """Count one answered model call for ``counters`` (``tokens``: input plus output)."""
        with self._lock:
            self._model = ModelUsage(
                calls=self._model.calls + 1,
                tokens=self._model.tokens + tokens,
                cost_usd=self._model.cost_usd + cost_usd,
            )

    def _call(self, declaration: ToolDeclaration, args: dict[str, JsonValue]) -> ToolCallInfo:
        with self._lock:
            history = tuple(self._history)
            model = self._model
        return ToolCallInfo(
            tool=declaration, args=args, history=history, user=self._user, model=model
        )

    def _ask(
        self,
        raw: GuardDecision,
        tool: str,
        args: dict[str, JsonValue],
        checks: tuple[Mapping[str, JsonValue], ...],
    ) -> Decision:
        """Ask ``approve`` about each policy that wants approval; the first no stops it.

        A request that names no policy is refused without asking.
        """
        if not raw.awaiting_approval:
            return Decision(
                action="deny", policy_id=raw.policy_id, reason=raw.reason, checks=checks
            )
        for policy_id in raw.awaiting_approval:
            reason = raw.reason if policy_id == raw.policy_id else None
            request = ApprovalRequest(
                policy_id=policy_id,
                tool=tool,
                args=MappingProxyType(dict(args)),
                reason=reason,
                user=MappingProxyType(dict(self._user)),
            )
            if not self._approved(request):
                return Decision(action="deny", policy_id=policy_id, reason=reason, checks=checks)
        return Decision(action="approve", policy_id=raw.policy_id, reason=raw.reason, checks=checks)

    def _approved(self, request: ApprovalRequest) -> bool:
        if self._approve is None:
            return False
        try:
            return self._approve(request) is True
        except Exception:  # the application could not answer: the answer is no
            return False

    def _refuse(self, tool: str, args: dict[str, JsonValue]) -> Decision:
        reason = _NOT_DECLARED.format(name=tool)
        self._append(ToolCallRecord(tool=tool, args=args, error=reason, refused=True))
        return Decision(action="block", reason=reason)

    def _append(self, record: ToolCallRecord) -> None:
        with self._lock:
            self._history.append(record)


def _invalid_message(invalid: ConfigValidationError) -> str:
    """The first issues, located like ``agenttrust validate`` prints them."""
    issues = [issue for issue in invalid.issues if isinstance(issue, ConfigIssue)]
    shown = "; ".join(_located(issue) for issue in issues[:_SHOWN_ISSUES])
    more = len(issues) - _SHOWN_ISSUES
    tail = f" (and {more} more; run 'agenttrust validate')" if more > 0 else ""
    return f"the project is not valid: {shown}{tail}"


def _located(issue: ConfigIssue) -> str:
    where = issue.file if issue.line is None else f"{issue.file}:{issue.line}"
    return f"{where} [{issue.code}] {issue.message}"


def _failed(failure: Exception) -> GuardDecision:
    return GuardDecision(
        action=GuardAction.BLOCK, reason=_GUARD_FAILED.format(kind=type(failure).__name__)
    )


def _with_phase(
    checks: tuple[dict[str, JsonValue], ...], phase: str
) -> tuple[Mapping[str, JsonValue], ...]:
    return tuple(MappingProxyType({**check, PHASE_ATTRIBUTE: phase}) for check in checks)


def _stop_message(decision: Decision) -> str:
    """The error a stopped call leaves in the history, as the harness writes it."""
    reason = decision.reason or "the call is not allowed"
    if decision.action == "deny":
        reason = (
            f"{_APPROVAL_REQUIRED}: {decision.reason}" if decision.reason else _APPROVAL_REQUIRED
        )
    if decision.policy_id is not None:
        return f"blocked by policy '{decision.policy_id}': {reason}"
    return f"blocked: {reason}"
