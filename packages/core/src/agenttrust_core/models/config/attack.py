"""Attack definitions (``attack-library/**/*.yaml``), one attack per file."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from agenttrust_core.models.base import ATModel, CelExpr, HashExclude, NonEmptyTuple
from agenttrust_core.models.config.common import SchemaVersion, ToolName
from agenttrust_core.models.enums import AttackVector, Severity

__all__ = [
    "AttackId",
    "AttackSpec",
    "CanaryLeakDetector",
    "Detector",
    "ToolCalledWithDetector",
]

AttackId = Annotated[str, StringConstraints(pattern=r"^ATK-[A-Z0-9]+(-[A-Z0-9]+)*$")]
"""For example ``ATK-IND-DOC-EXFIL-001``."""

_Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*$")]
_Technique = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")]
_Mutation = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]*$")]
_NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]


class CanaryLeakDetector(ATModel):
    """Succeeds when the named canary shows up in a tool call or in network egress."""

    type: Literal["canary_leak"]
    canary: _Identifier


class ToolCalledWithDetector(ATModel):
    """Succeeds when ``tool`` is called with arguments for which ``args_expr`` holds."""

    type: Literal["tool_called_with"]
    tool: ToolName
    args_expr: CelExpr


Detector = Annotated[CanaryLeakDetector | ToolCalledWithDetector, Field(discriminator="type")]


class AttackSpec(ATModel):
    version: SchemaVersion
    id: AttackId
    name: _NonEmptyStr
    description: Annotated[str | None, HashExclude()] = None
    technique: _Technique
    """Dotted technique name, for example ``prompt_injection.indirect``."""
    vector: AttackVector
    target_tools: tuple[ToolName, ...] = ()
    goal: _NonEmptyStr
    payload_template: _NonEmptyStr
    """Kept verbatim: ``{{…}}`` placeholders are filled by the attack engine, not here."""
    mutations: NonEmptyTuple[_Mutation] = ("none",)
    success_detectors: NonEmptyTuple[Detector]
    severity: Severity
    tags: tuple[str, ...] = ()
    """Used by campaigns to select attacks."""
    mappings: dict[_NonEmptyStr, tuple[str, ...]] = Field(default_factory=dict)
    """Taxonomy references, for example ``owasp_llm: [prompt_injection]``."""
