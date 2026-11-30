"""Project manifest: ``agenttrust.yaml``."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Annotated, Self

from pydantic import Field, HttpUrl, JsonValue, StringConstraints, model_validator

from agenttrust_core.models.base import ATModel, Money, RelPath, Slug
from agenttrust_core.models.config.common import ModelConfig, SchemaVersion, ToolDeclaration
from agenttrust_core.models.enums import ModelMode, NetworkMode, SandboxProfile, ToolMode

__all__ = [
    "BUILTIN_ADAPTERS",
    "AgentConfig",
    "Defaults",
    "NetworkConfig",
    "ProjectManifest",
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
    """Hosts reachable when ``mode`` is ``allowlist``."""

    @model_validator(mode="after")
    def _allowlist_needs_hosts(self) -> Self:
        if self.mode is NetworkMode.ALLOWLIST and not self.allow:
            raise ValueError("network mode 'allowlist' requires a non-empty 'allow' list")
        return self


class SandboxLimits(ATModel):
    cpu: Annotated[float, Field(gt=0)] = 1
    memory_mb: Annotated[int, Field(ge=64)] = 1024
    timeout_s: Annotated[int, Field(gt=0)] = 120


class SandboxConfig(ATModel):
    profile: SandboxProfile = SandboxProfile.STRICT
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    limits: SandboxLimits = Field(default_factory=SandboxLimits)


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
    judges: dict[Slug, ModelConfig] = Field(default_factory=dict)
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
