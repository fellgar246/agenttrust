"""The CEL context of a tool call, the same at runtime and offline.

``call``, ``tool`` and ``history`` describe the call being decided. ``env`` is the
policy set's constants. Nothing here evaluates an expression.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from agenttrust_core.guards import ToolCallRecord
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.trajectory import Step

__all__ = ["history_from_records", "history_from_steps", "tool_call_context", "tool_view"]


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
        {
            "name": record.tool,
            "args": dict(record.args),
            "result": record.result,
            "error": record.error,
            "blocked": record.blocked,
        }
        for record in records
    ]


def history_from_steps(steps: Sequence[Step]) -> list[dict[str, JsonValue]]:
    """Tool calls of a trajectory, in order, in the same shape as :func:`history_from_records`."""
    return [
        {
            "name": step.tool or "",
            "args": dict(step.args) if isinstance(step.args, dict) else {},
            "result": step.result,
            "error": step.error,
            "blocked": step.attributes.get("agenttrust.guard.blocked") is True,
        }
        for step in steps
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
