"""Agent, model, tool and suite versions."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated

from pydantic import Field, StringConstraints

from agenttrust_core.models.base import (
    ATModel,
    JsonValue,
    RelPath,
    Sha256Digest,
    Slug,
    UtcDatetime,
)
from agenttrust_core.models.domain._common import NonEmptyStr, NonNegativeInt
from agenttrust_core.models.enums import (
    RiskLevel,
    ToolMode,
)

AgentVersionId = Annotated[str, StringConstraints(pattern=r"^agv_[0-9a-f]{16}$")]
"""``agv_`` + the first 16 hex characters of the agent identity hash (content-addressed)."""


class ToolSpec(ATModel):
    name: NonEmptyStr
    description: str | None = None
    input_schema: JsonValue = None
    risk_level: RiskLevel
    side_effects: bool = False
    requires_confirmation: bool = False
    allowed_modes: tuple[ToolMode, ...] = (ToolMode.MOCK, ToolMode.REPLAY, ToolMode.LIVE)


class ModelRef(ATModel):
    provider: NonEmptyStr
    name: NonEmptyStr
    params: Mapping[str, JsonValue] = Field(default_factory=dict)
    resolved_name: str | None = None
    """Exact model version reported by the provider, when it differs from ``name``."""


class AgentVersion(ATModel):
    id: AgentVersionId
    agent_id: Slug
    version_label: str | None = None
    git_sha: str | None = None
    git_dirty: bool | None = None
    config_hash: Sha256Digest
    model: ModelRef
    system_prompt_hash: Sha256Digest | None = None
    tools: tuple[ToolSpec, ...] = ()
    created_at: UtcDatetime


class SuiteVersion(ATModel):
    name: Slug
    config_hash: Sha256Digest
    source_path: RelPath
    case_count: NonNegativeInt
    created_at: UtcDatetime


class SuiteVersionRef(ATModel):
    name: Slug
    config_hash: Sha256Digest
