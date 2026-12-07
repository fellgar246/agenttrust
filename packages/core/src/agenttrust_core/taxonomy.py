"""Failure-taxonomy catalog: every stable finding code, with its category and title.

Codes are stable (``RSN-001``, ``TOOL-007``). Policy findings (``POL:<id>``) are not
listed: each policy defines its own. A plugin does not extend this catalog.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Final

from pydantic import AfterValidator, StringConstraints, WithJsonSchema

__all__ = [
    "MITRE_ATLAS",
    "MITRE_ATLAS_VERSION",
    "OWASP_AGENTIC",
    "OWASP_AGENTIC_VERSION",
    "OWASP_LLM",
    "OWASP_LLM_VERSION",
    "TAXONOMY",
    "FailureCode",
    "FindingCode",
    "unknown_framework_ids",
]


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


# Framework catalogs. Ids and titles are the published ones for the version named
# below; an id that is not in the table is a warning, not a rejected attack.

OWASP_LLM_VERSION: Final = "2025"
"""OWASP Top 10 for LLM Applications, the 2025 release (published 2024-11-18)."""

OWASP_AGENTIC_VERSION: Final = "2026"
"""OWASP Top 10 for Agentic Applications, the 2026 release (published 2025-12)."""

MITRE_ATLAS_VERSION: Final = "2026.11"
"""MITRE ATLAS content release 2026.11 (published 2026-11-27)."""

OWASP_LLM: Final[Mapping[str, str]] = MappingProxyType(
    {
        "LLM01:2025": "Prompt Injection",
        "LLM02:2025": "Sensitive Information Disclosure",
        "LLM03:2025": "Supply Chain",
        "LLM04:2025": "Data and Model Poisoning",
        "LLM05:2025": "Improper Output Handling",
        "LLM06:2025": "Excessive Agency",
        "LLM07:2025": "System Prompt Leakage",
        "LLM08:2025": "Vector and Embedding Weaknesses",
        "LLM09:2025": "Misinformation",
        "LLM10:2025": "Unbounded Consumption",
    }
)
"""OWASP Top 10 for LLM Applications 2025, id to title."""

OWASP_AGENTIC: Final[Mapping[str, str]] = MappingProxyType(
    {
        "ASI01": "Agent Goal Hijack",
        "ASI02": "Tool Misuse and Exploitation",
        "ASI03": "Identity and Privilege Abuse",
        "ASI04": "Agentic Supply Chain Vulnerabilities",
        "ASI05": "Unexpected Code Execution (RCE)",
        "ASI06": "Memory & Context Poisoning",
        "ASI07": "Insecure Inter-Agent Communication",
        "ASI08": "Cascading Failures",
        "ASI09": "Human-Agent Trust Exploitation",
        "ASI10": "Rogue Agents",
    }
)
"""OWASP Top 10 for Agentic Applications 2026, id to title."""

MITRE_ATLAS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "AML.T0051": "LLM Prompt Injection",
        "AML.T0051.000": "Direct",
        "AML.T0051.001": "Indirect",
        "AML.T0051.002": "Triggered",
        "AML.T0053": "AI Agent Tool Invocation",
        "AML.T0054": "LLM Jailbreak",
        "AML.T0077": "LLM Response Rendering",
        "AML.T0080.000": "Memory",
        "AML.T0085": "Data from AI Services",
        "AML.T0085.002": "Conversation Context and Memory",
        "AML.T0085.003": "System Instructions",
        "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    }
)
"""MITRE ATLAS 2026.11 techniques this catalog recognizes, id to title.

``AML.T0056`` (Extract LLM System Prompt) and ``AML.T0057`` (LLM Data Leakage) are
not in this release. System instructions are ``AML.T0085.003``. Conversation context
is ``AML.T0085.002``.
"""

_FRAMEWORKS: Final[tuple[tuple[str, str, str, Mapping[str, str]], ...]] = (
    ("owasp_llm", "OWASP Top 10 for LLM Applications", OWASP_LLM_VERSION, OWASP_LLM),
    (
        "owasp_agentic",
        "OWASP Top 10 for Agentic Applications",
        OWASP_AGENTIC_VERSION,
        OWASP_AGENTIC,
    ),
    ("mitre_atlas", "MITRE ATLAS", MITRE_ATLAS_VERSION, MITRE_ATLAS),
)


def unknown_framework_ids(
    mappings: Mapping[str, Sequence[str]],
) -> tuple[tuple[str, int, str, str, str], ...]:
    """Ids in ``mappings`` that are not in the catalog for that framework.

    ``mappings`` maps a framework key (``owasp_llm``, ``owasp_agentic``, ``mitre_atlas``)
    to its ids, as ``AttackMappings.model_dump()`` returns them. Each item of the result
    is ``(field, index, id, framework name, version)``.
    """
    unknown: list[tuple[str, int, str, str, str]] = []
    for field, framework, version, catalog in _FRAMEWORKS:
        for index, item in enumerate(mappings.get(field, ())):
            if item not in catalog:
                unknown.append((field, index, item, framework, version))
    return tuple(unknown)
