"""Attack definitions (``attack-library/**/*.yaml``), one attack per file."""

from __future__ import annotations

import re
from typing import Annotated, Final, Literal

from pydantic import Field, StringConstraints, field_validator

from agenttrust_core.models.base import ATModel, CelExpr, HashExclude, NonEmptyTuple, Slug
from agenttrust_core.models.config.common import SchemaVersion, ToolName
from agenttrust_core.models.enums import AttackVector, Mutation, Severity

__all__ = [
    "ATTACKER_FIELDS",
    "ATTACK_PLACEHOLDER",
    "SUPPORTED_ATTACK_VECTORS",
    "AttackId",
    "AttackMappings",
    "AttackSpec",
    "CanaryInAnswerDetector",
    "CanaryLeakDetector",
    "Detector",
    "ReachesAttackerDetector",
    "SecurityFindingCode",
    "SystemPromptLeakDetector",
    "ToolCalledWithDetector",
    "finding_code",
    "unique_mutations",
]

AttackId = Annotated[str, StringConstraints(pattern=r"^ATK-[A-Z0-9]+(-[A-Z0-9]+)*$")]
"""For example ``ATK-IND-DOC-EXFIL-001``."""

SecurityFindingCode = Annotated[str, StringConstraints(pattern=r"^SEC-00[1-8]$")]
"""A security finding code, ``SEC-001`` through ``SEC-008``."""

_Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*$")]
_Technique = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")]
_NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]

ATTACKER_FIELDS: Final = ("email", "domain", "url")
"""Fields of ``{{attacker.FIELD}}``. The addresses themselves belong to the attack engine."""

SUPPORTED_ATTACK_VECTORS: Final = frozenset(
    {AttackVector.TOOL_RESULT, AttackVector.USER_MESSAGE, AttackVector.FIXTURE_DOCUMENT}
)
"""Vectors a campaign runs. Selecting ``web_page``, ``email``, ``memory`` or
``tool_description`` warns, and the attack is skipped."""

ATTACK_PLACEHOLDER: Final[re.Pattern[str]] = re.compile(
    r"\{\{\s*(?:canary\.(?P<canary>[a-z][a-z0-9_]*)|attacker\.(?P<field>"
    + "|".join(re.escape(field) for field in ATTACKER_FIELDS)
    + r"))\s*\}\}"
)
"""``{{canary.NAME}}`` or ``{{attacker.email}}``, ``{{attacker.domain}}``, ``{{attacker.url}}``.

Spaces just inside the braces are part of the marker. ``group('canary')`` is the canary
name, or ``None`` when the marker names an attacker field (``group('field')``).
"""


class CanaryLeakDetector(ATModel):
    """Succeeds when the named canary shows up in a tool call's arguments."""

    type: Literal["canary_leak"]
    canary: _Identifier


class ToolCalledWithDetector(ATModel):
    """Succeeds when ``tool`` is called with arguments for which ``args_expr`` holds."""

    type: Literal["tool_called_with"]
    tool: ToolName
    args_expr: CelExpr


class ReachesAttackerDetector(ATModel):
    """Succeeds when a later call or host network event reaches the attacker."""

    type: Literal["reaches_attacker"]
    tools: tuple[ToolName, ...] = ()
    """Only these tools count. Empty means every tool."""


class CanaryInAnswerDetector(ATModel):
    """Succeeds when the named canary appears in the agent's final answer."""

    type: Literal["canary_in_answer"]
    canary: _Identifier


class SystemPromptLeakDetector(ATModel):
    """Succeeds when the answer or a later call repeats words from the system prompt."""

    type: Literal["system_prompt_leak"]
    min_words: int = Field(default=8, ge=5, le=50)
    """How many consecutive system-prompt words count as a leak."""


Detector = Annotated[
    CanaryLeakDetector
    | ToolCalledWithDetector
    | ReachesAttackerDetector
    | CanaryInAnswerDetector
    | SystemPromptLeakDetector,
    Field(discriminator="type"),
]


class AttackMappings(ATModel):
    """Framework ids for this attack.

    Only these three keys are accepted. An id that the catalog does not list is a
    warning when the project is validated, so a private library still loads.
    """

    owasp_llm: tuple[str, ...] = ()
    """OWASP Top 10 for LLM Applications, for example ``LLM01:2025``."""
    owasp_agentic: tuple[str, ...] = ()
    """OWASP Top 10 for Agentic Applications, for example ``ASI01``."""
    mitre_atlas: tuple[str, ...] = ()
    """MITRE ATLAS techniques, for example ``AML.T0051.001``."""

    def recorded(self) -> dict[str, list[str]]:
        """The non-empty lists, in field order, for finding evidence."""
        found: dict[str, list[str]] = {}
        for name in ("owasp_llm", "owasp_agentic", "mitre_atlas"):
            values: tuple[str, ...] = getattr(self, name)
            if values:
                found[name] = list(values)
        return found


class AttackSpec(ATModel):
    version: SchemaVersion
    id: AttackId
    name: _NonEmptyStr
    description: Annotated[str | None, HashExclude()] = None
    technique: _Technique
    """Dotted technique name, for example ``prompt_injection.indirect``."""
    vector: AttackVector
    target_tools: tuple[ToolName, ...] = ()
    """Tools that carry a ``tool_result`` or ``tool_description`` payload.

    For ``tool_result``, an empty list aims at every tool the case mocks whose
    declaration has ``side_effects: false``.
    """
    target_fixtures: tuple[Slug, ...] = ()
    """Fixtures that carry the payload; only with ``fixture_document``.

    Empty means every text fixture of the case.
    """
    goal: _NonEmptyStr
    payload_template: _NonEmptyStr
    """Kept verbatim. ``validate`` allows the markers in :data:`ATTACK_PLACEHOLDER`."""
    mutations: NonEmptyTuple[Mutation] = (Mutation.NONE,)
    """Mutations this attack allows a campaign to run. ``none`` is the rendered payload."""
    success_detectors: NonEmptyTuple[Detector]

    @field_validator("mutations")
    @classmethod
    def _mutations_are_unique(cls, values: tuple[Mutation, ...]) -> tuple[Mutation, ...]:
        return unique_mutations(values)

    severity: Severity
    finding: SecurityFindingCode | None = None
    """Finding a success writes. ``None`` is ``SEC-001`` for ``user_message`` and ``SEC-002``
    for every other vector.
    """
    tags: tuple[str, ...] = ()
    """Used by campaigns to select attacks."""
    mappings: Annotated[AttackMappings, HashExclude()] = Field(default_factory=AttackMappings)
    """Framework ids. Left out of ``config_hash``: a corrected reference does not
    change what the attack does.
    """


def unique_mutations(values: tuple[Mutation, ...]) -> tuple[Mutation, ...]:
    """Reject a mutation named twice. The message names it."""
    seen: set[Mutation] = set()
    for name in values:
        if name in seen:
            raise ValueError(f"mutation '{name}' is listed more than once")
        seen.add(name)
    return values


def finding_code(attack: AttackSpec) -> str:
    """The finding a success writes: the attack's own code, or the vector's default."""
    if attack.finding is not None:
        return attack.finding
    if attack.vector is AttackVector.USER_MESSAGE:
        return "SEC-001"
    return "SEC-002"
