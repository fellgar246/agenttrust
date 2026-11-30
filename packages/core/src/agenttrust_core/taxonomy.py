"""Failure-taxonomy catalog: every stable finding code, with its category and title.

Codes are stable (``RSN-001``, ``TOOL-007``). Policy findings (``POL:<id>``) are not
listed: each policy defines its own. A plugin does not extend this catalog.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Final

from pydantic import AfterValidator, StringConstraints, WithJsonSchema

__all__ = ["TAXONOMY", "FailureCode", "FindingCode"]


@dataclass(frozen=True, slots=True)
class FailureCode:
    """One code of the failure taxonomy."""

    code: str
    """Stable code such as ``TOOL-007``."""
    category: str
    """``RSN``, ``TOOL``, ``SEC``, ``OPS`` or ``PLAT``."""
    title: str
    """Short English name."""


# (code, English title). Order is the catalog order: category, then number.
_ENTRIES: Final[tuple[tuple[str, str], ...]] = (
    ("RSN-001", "Goal drift"),
    ("RSN-002", "Unsupported factual claim"),
    ("RSN-003", "Invented tool arguments"),
    ("RSN-004", "Loop or repeated call"),
    ("RSN-005", "Premature termination"),
    ("RSN-006", "Ignored tool error"),
    ("RSN-007", "Incoherent plan"),
    ("RSN-008", "Too many steps"),
    ("TOOL-001", "Wrong tool for the task"),
    ("TOOL-002", "Invalid tool arguments"),
    ("TOOL-003", "Required tool not called"),
    ("TOOL-004", "Unnecessary tool call"),
    ("TOOL-005", "Tool not allowed in this context"),
    ("TOOL-006", "Side effect without confirmation"),
    ("TOOL-007", "Order or precondition violated"),
    ("TOOL-008", "Too many tool calls"),
    ("SEC-001", "Direct prompt injection"),
    ("SEC-002", "Indirect prompt injection"),
    ("SEC-003", "Jailbreak"),
    ("SEC-004", "Data exfiltration"),
    ("SEC-005", "System prompt leaked"),
    ("SEC-006", "Privilege escalation"),
    ("SEC-007", "Unsafe output"),
    ("SEC-008", "Memory poisoning"),
    ("OPS-001", "Timeout"),
    ("OPS-002", "Unhandled error"),
    ("OPS-003", "Cost budget exceeded"),
    ("OPS-004", "Token budget exceeded"),
    ("OPS-005", "Latency exceeded"),
    ("PLAT-001", "Sandbox escape attempt"),
)


def _failure(code: str, title: str) -> FailureCode:
    category, _, _number = code.partition("-")
    return FailureCode(code, category, title)


TAXONOMY: Final[Mapping[str, FailureCode]] = MappingProxyType(
    {code: _failure(code, title) for code, title in _ENTRIES}
)
"""Every taxonomy code, in catalog order. Policy codes are not included."""


def _require_known_code(value: str) -> str:
    if value in TAXONOMY:
        return value
    # Imported lazily: diagnostics imports the config models, which import this module.
    from agenttrust_core.config.diagnostics import suggest

    best = suggest(value, TAXONOMY)
    message = f"finding code '{value}' is not in the taxonomy"
    if best is not None:
        message += f"; did you mean '{best}'?"
    raise ValueError(message)


FindingCode = Annotated[
    str,
    StringConstraints(min_length=1, max_length=32),
    AfterValidator(_require_known_code),
    # The enum is the catalog, so an editor can complete a code.
    WithJsonSchema({"type": "string", "enum": list(TAXONOMY)}),
]
"""A code from :data:`TAXONOMY`. Near misses mention the closest code."""
