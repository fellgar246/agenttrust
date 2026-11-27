"""The CEL context, the same shape at runtime and offline.

A ``tool_call`` expression sees ``call``, ``tool``, ``history`` and ``env``.
``history`` is the trial's earlier tool calls, oldest first. A suite ``expr`` sees
``trace`` (every tool call of the trial, in that same shape) and ``output`` (the final
answer, or ``null`` when the trial produced none). Nothing here evaluates an expression.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from agenttrust_core.guards import ToolCallRecord
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.domain import TrialOutput
from agenttrust_core.models.trajectory import Step, StepKind, Trajectory

__all__ = [
    "expr_context",
    "history_from_records",
    "history_from_steps",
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
            blocked=step.attributes.get("agenttrust.guard.blocked") is True,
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
) -> dict[str, JsonValue]:
    """Root variables of a ``tool_call`` expression."""
    return {
        "call": {"name": name, "args": dict(args)},
        "tool": dict(tool),
        "history": {"tool_calls": [dict(item) for item in history]},
        "env": dict(env),
    }


def expr_context(trajectory: Trajectory, output: TrialOutput | None) -> dict[str, JsonValue]:
    """Root variables of a suite ``expr``: every tool call, and the final answer."""
    data = None if output is None else output.data
    seen = (
        None
        if output is None
        else {"text": output.text, "data": dict(data) if isinstance(data, dict) else data}
    )
    calls: list[JsonValue] = []
    calls.extend(history_from_steps(trajectory.steps))
    return {"trace": {"tool_calls": calls}, "output": seen}


def _recorded_call(
    *,
    name: str,
    args: object,
    result: JsonValue,
    error: str | None,
    blocked: bool,
) -> dict[str, JsonValue]:
    return {
        "name": name,
        "args": dict(args) if isinstance(args, Mapping) else {},
        "result": dict(result) if isinstance(result, dict) else result,
        "error": error,
        "blocked": blocked,
    }
