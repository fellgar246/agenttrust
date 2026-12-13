"""Project manifest: ``agenttrust.yaml``."""

from __future__ import annotations

import re
from collections.abc import Sequence
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import Field, HttpUrl, JsonValue, StringConstraints, field_validator, model_validator

from agenttrust_core.egress import parse_allow_entry
from agenttrust_core.models.base import ATModel, Money, RelPath, Slug
from agenttrust_core.models.config.common import ModelConfig, SchemaVersion, ToolDeclaration
from agenttrust_core.models.enums import ModelMode, NetworkMode, SandboxProfile, Severity, ToolMode

__all__ = [
    "BUILTIN_ADAPTERS",
    "AgentConfig",
    "Defaults",
    "DetectorCode",
    "DetectorSettings",
    "EvaluatorsConfig",
    "NetworkConfig",
    "PiiKind",
    "ProjectManifest",
    "RedactionConfig",
    "RedactionPattern",
    "SandboxConfig",
    "SandboxLimits",
]

BUILTIN_ADAPTERS = frozenset({"python", "http", "langgraph"})
"""Adapters shipped with AgentTrust. Others are provided by plugins."""

_ENTRYPOINT_ADAPTERS = frozenset({"python", "langgraph"})
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_ENTRYPOINT_RE = re.compile(rf"^{_IDENT}(\.{_IDENT})*:{_IDENT}(\.{_IDENT})*$")


def _first_duplicate(values: Sequence[str]) -> str | None:
    seen: set[str] = set()
    for value in values:
        if value in seen:
            return value
        seen.add(value)
    return None


class AgentConfig(ATModel):
    name: Slug
    adapter: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]*$")] = "python"
    entrypoint: Annotated[str, StringConstraints(pattern=_ENTRYPOINT_RE.pattern)] | None = None
    """``module.path:attribute``, for the ``python`` and ``langgraph`` adapters."""
    endpoint: HttpUrl | None = None
    """URL of the agent, for the ``http`` adapter."""
    model: ModelConfig
    tools: tuple[ToolDeclaration, ...] = ()

    @model_validator(mode="after")
    def _target_matches_adapter(self) -> Self:
        if self.entrypoint is not None and self.endpoint is not None:
            raise ValueError("set either 'entrypoint' or 'endpoint', not both")
        if self.adapter in _ENTRYPOINT_ADAPTERS and self.entrypoint is None:
            raise ValueError(f"adapter '{self.adapter}' requires 'entrypoint'")
        if self.adapter == "http" and self.endpoint is None:
            raise ValueError("adapter 'http' requires 'endpoint'")
        return self

    @model_validator(mode="after")
    def _tool_names_are_unique(self) -> Self:
        duplicate = _first_duplicate([tool.name for tool in self.tools])
        if duplicate is not None:
            raise ValueError(f"tool '{duplicate}' is declared more than once")
        return self


class NetworkConfig(ATModel):
    mode: NetworkMode = NetworkMode.DENY
    allow: tuple[Annotated[str, StringConstraints(min_length=1)], ...] = ()
    """Hosts reachable when ``mode`` is ``allowlist``: ``api.example.com`` or ``*.example.com``."""

    @field_validator("allow", mode="before")
    @classmethod
    def _normalize_allow(cls, allow: object) -> object:
        if not isinstance(allow, (list, tuple)):
            return allow
        normalized: list[object] = []
        for entry in allow:
            if not isinstance(entry, str):
                normalized.append(entry)
                continue
            try:
                normalized.append(parse_allow_entry(entry).canonical())
            except ValueError as error:
                raise ValueError(str(error)) from None
        return normalized

    @model_validator(mode="after")
    def _allowlist_needs_hosts(self) -> Self:
        if self.mode is NetworkMode.ALLOWLIST and not self.allow:
            raise ValueError("network mode 'allowlist' requires a non-empty 'allow' list")
        return self


class SandboxLimits(ATModel):
    cpu: Annotated[float, Field(gt=0)] = 1
    memory_mb: Annotated[int, Field(ge=64)] = 1024
    timeout_s: Annotated[int, Field(gt=0)] = 120
    model_calls: Annotated[int, Field(ge=1)] = 50
    """Model calls one trial may make; replayed calls count too."""
    model_usd: Annotated[Money, Field(gt=0)] | None = None
    """Model spend one trial may reach; None means no cap. Replayed calls cost nothing."""
    max_blocked: Annotated[int, Field(ge=1)] = 20
    """Blocked attempts one trial may make; one more ends the trial (SandboxKillSwitch)."""


class SandboxConfig(ATModel):
    profile: SandboxProfile = SandboxProfile.STRICT
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    limits: SandboxLimits = Field(default_factory=SandboxLimits)


class PiiKind(StrEnum):
    """Payload-only detectors a project turns on. All are off unless listed."""

    EMAIL = "email"
    CREDIT_CARD = "credit_card"
    SSN = "ssn"


class RedactionPattern(ATModel):
    """A project pattern. ``name`` is the marker type: ``[REDACTED:<name>]``."""

    name: Slug
    regex: Annotated[str, StringConstraints(min_length=1)]


class RedactionConfig(ATModel):
    """How this project redacts what it stores or sends. Absent, the built-in layers run.

    The block is not part of the agent ``config_hash``: changing it does not start a
    new agent version.
    """

    entropy: bool = True
    """Replace high-entropy tokens in payloads. ``false`` leaves them."""
    pii: tuple[PiiKind, ...] = ()
    """``email`` and ``credit_card``. Empty unless the project opts in."""
    patterns: tuple[RedactionPattern, ...] = Field(default=(), max_length=50)
    detectors: tuple[Slug, ...] = ()
    """Entry points from the ``agenttrust.redaction_detectors`` group."""


DetectorCode = Literal["RSN-003", "RSN-006", "TOOL-002", "TOOL-005", "TOOL-006"]
"""The taxonomy codes the built-in trial detectors raise."""


class DetectorSettings(ATModel):
    enabled: bool = True
    severity: Severity | None = None
    """Severity of its findings; ``None`` keeps the detector's own."""


class EvaluatorsConfig(ATModel):
    detectors: dict[DetectorCode, DetectorSettings] = Field(default_factory=dict)
    """Settings of the detectors that run on every trial, by the code they raise.
    A detector without an entry runs with its own severity."""


class Defaults(ATModel):
    repeat: Annotated[int, Field(ge=1)] = 3
    tool_mode: ToolMode = ToolMode.MOCK
    model_mode: ModelMode = ModelMode.LIVE
    """``replay`` answers model calls from the cassettes; ``run --record`` writes them."""
    cassettes: RelPath = "cassettes"
    """Directory of the cassettes: ``<cassettes>/<suite>/<case>.jsonl``."""
    budget_usd: Money | None = None


class ProjectManifest(ATModel):
    version: SchemaVersion
    project: Slug
    agent: AgentConfig
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    defaults: Defaults = Field(default_factory=Defaults)
    suites: tuple[RelPath, ...] = ()
    campaigns: tuple[RelPath, ...] = ()
    policies: tuple[RelPath, ...] = ()
    gates: tuple[RelPath, ...] = ()
    quarantine: RelPath | None = None
    judges: dict[Slug, ModelConfig] = Field(default_factory=dict)
    evaluators: EvaluatorsConfig = Field(default_factory=EvaluatorsConfig)
    """How the trials are evaluated. Not part of the agent identity hash."""
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    """Project redaction. Not part of the agent identity hash."""
    retention_days: Annotated[int, Field(ge=1)] | None = None
    """How long runs stay in ``.agenttrust/`` before ``agenttrust gc`` deletes them.

    Used when ``gc`` is run without ``--older-than``. A run is removed when it started
    more than this many days ago.
    """
    integrations: dict[str, dict[str, JsonValue]] = Field(default_factory=dict)
    """Provider blocks (for example ``aws``). Validated by the provider plugin, if any."""

    @model_validator(mode="after")
    def _file_lists_have_no_duplicates(self) -> Self:
        for field in ("suites", "campaigns", "policies", "gates"):
            duplicate = _first_duplicate(getattr(self, field))
            if duplicate is not None:
                raise ValueError(f"'{duplicate}' is listed more than once in '{field}'")
        return self
