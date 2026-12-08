"""The CEL context, the same shape at runtime and offline.

A ``tool_call`` expression sees ``call``, ``tool``, ``history``, ``env``, ``user`` and
``counters``. ``history`` is the trial's earlier tool calls, oldest first. ``user`` is
the case's ``input.context.user`` (empty when the case has none). ``counters`` counts
the tool calls that ran before this one and the model calls answered so far; at
runtime the host keeps them, offline they come from the trace, and both give the same
numbers for the same trial. A suite ``expr`` sees
``trace`` (every tool call of the trial, in that same shape) and ``output`` (the final
answer, or ``null`` when the trial produced none). A ``final_output`` policy sees
``output``, ``trace``, ``env``, ``user`` and ``counters`` (the whole trial). Nothing
here evaluates an expression.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from decimal import Decimal

from agenttrust_core.guards import ModelUsage, ToolCallRecord
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.domain import TrialOutput
from agenttrust_core.models.trajectory import (
    BLOCKED_ATTRIBUTE,
    REFUSED_ATTRIBUTE,
    Step,
    StepKind,
    Trajectory,
)

__all__ = [
    "counters_from_records",
    "counters_from_steps",
    "expr_context",
    "history_from_records",
    "history_from_steps",
    "output_context",
    "output_view",
    "policy_user",
    "tool_call_context",
    "tool_view",
]


def tool_view(declaration: ToolDeclaration) -> dict[str, JsonValue]:
    """The tool as an expression sees it: the manifest declaration, not the call."""
    return {
        "name": declaration.name,
        "risk": declaration.risk.value,
        "side_effects": declaration.side_effects,
        "requires_confirmation": declaration.requires_confirmation,
    }


def history_from_records(records: Sequence[ToolCallRecord]) -> list[dict[str, JsonValue]]:
    """Earlier calls of the trial, oldest first, as ``history.tool_calls``."""
    return [
        _recorded_call(
            name=record.tool,
            args=record.args,
            result=record.result,
            error=record.error,
            blocked=record.blocked,
            refused=record.refused,
        )
        for record in records
    ]


def history_from_steps(steps: Sequence[Step]) -> list[dict[str, JsonValue]]:
    """Tool calls of a trajectory, in order, in the same shape as :func:`history_from_records`.

    Steps that are not tool calls are skipped, so a model call between two tools does
    not appear in ``history`` or ``trace``.
    """
    return [
        _recorded_call(
            name=step.tool or "",
            args=step.args,
            result=step.result,
            error=step.error,
            blocked=step.attributes.get(BLOCKED_ATTRIBUTE) is True,
            refused=step.attributes.get(REFUSED_ATTRIBUTE) is True,
        )
        for step in steps
        if step.kind is StepKind.TOOL
    ]


def tool_call_context(
    *,
    name: str,
    args: Mapping[str, JsonValue],
    tool: Mapping[str, JsonValue],
    history: Sequence[Mapping[str, JsonValue]],
    env: Mapping[str, JsonValue],
    user: Mapping[str, JsonValue],
    counters: Mapping[str, JsonValue],
) -> dict[str, JsonValue]:
    """Root variables of a ``tool_call`` expression."""
    return {
        "call": {"name": name, "args": dict(args)},
        "tool": dict(tool),
        "history": {"tool_calls": [dict(item) for item in history]},
        "env": dict(env),
        "user": dict(user),
        "counters": dict(counters),
    }


def policy_user(context: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    """``user`` of a case's ``input.context``, or empty when it is missing or not a map."""
    user = context.get("user")
    return dict(user) if isinstance(user, dict) else {}


def counters_from_records(
    records: Sequence[ToolCallRecord], model: ModelUsage
) -> dict[str, JsonValue]:
    """``counters`` at runtime: the calls that ran, and the host's model usage."""
    ran = [record.tool for record in records if not (record.blocked or record.refused)]
    return _counters(ran, model.calls, model.tokens, Decimal(str(model.cost_usd)))


def counters_from_steps(steps: Sequence[Step]) -> dict[str, JsonValue]:
    """``counters`` offline, from the steps before the call, in trace order.

    A model call counts when it was answered (its span has no error), with the tokens
    and the cost its ``llm.call`` span recorded.
    """
    ran: list[str] = []
    calls = 0
    tokens = 0
    cost = Decimal(0)
    for step in steps:
        if step.kind is StepKind.TOOL and not step.stopped:
            ran.append(step.tool or "")
        elif step.kind is StepKind.LLM and step.error is None:
            calls += 1
            tokens += _int(step.attributes.get("gen_ai.usage.input_tokens"))
            tokens += _int(step.attributes.get("gen_ai.usage.output_tokens"))
            cost += _cost(step.attributes.get("agenttrust.llm.cost_usd"))
    return _counters(ran, calls, tokens, cost)


def _counters(ran: Sequence[str], calls: int, tokens: int, cost: Decimal) -> dict[str, JsonValue]:
    by_tool: dict[str, JsonValue] = {}
    for name in ran:
        count = by_tool.get(name, 0)
        by_tool[name] = (count if isinstance(count, int) else 0) + 1
    return {
        "tool_calls": len(ran),
        "by_tool": by_tool,
        "model_calls": calls,
        "tokens": tokens,
        "cost_usd": float(cost),
    }


def _int(value: JsonValue) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _cost(value: JsonValue) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
        return Decimal(0)
    return Decimal(str(float(value)))


def output_view(output: TrialOutput | None) -> dict[str, JsonValue] | None:
    """The final answer as an expression sees it: ``{text, data}``, or ``None``."""
    if output is None:
        return None
    data = output.data
    return {"text": output.text, "data": dict(data) if isinstance(data, dict) else data}


def expr_context(trajectory: Trajectory, output: TrialOutput | None) -> dict[str, JsonValue]:
    """Root variables of a suite ``expr``: every tool call, and the final answer."""
    calls: list[JsonValue] = []
    calls.extend(history_from_steps(trajectory.steps))
    return {"trace": {"tool_calls": calls}, "output": output_view(output)}


def output_context(
    *,
    output: Mapping[str, JsonValue],
    trace: Sequence[Mapping[str, JsonValue]],
    env: Mapping[str, JsonValue],
    user: Mapping[str, JsonValue],
    counters: Mapping[str, JsonValue],
) -> dict[str, JsonValue]:
    """Root variables of a ``final_output`` expression."""
    return {
        "output": dict(output),
        "trace": {"tool_calls": [dict(item) for item in trace]},
        "env": dict(env),
        "user": dict(user),
        "counters": dict(counters),
    }


def _recorded_call(
    *,
    name: str,
    args: object,
    result: JsonValue,
    error: str | None,
    blocked: bool,
    refused: bool,
) -> dict[str, JsonValue]:
    return {
        "name": name,
        "args": dict(args) if isinstance(args, Mapping) else {},
        "result": dict(result) if isinstance(result, dict) else result,
        "error": error,
        "blocked": blocked,
        "refused": refused,
    }
