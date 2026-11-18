"""Building blocks shared by the file formats."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import ConfigDict, Field, JsonValue, StringConstraints

from agenttrust_core.models.base import ATModel
from agenttrust_core.models.enums import RiskLevel, ToolMode

__all__ = [
    "Message",
    "ModelConfig",
    "ModelParams",
    "SchemaVersion",
    "ToolDeclaration",
    "ToolName",
]

SchemaVersion = Literal[1]
"""Version of a file format. Every file declares it as ``version: 1``."""

ToolName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")]


class ModelParams(ATModel):
    """Generation parameters for a model.

    Unlike every other model, unknown keys are accepted: providers have their own
    parameters. They are kept in ``model_extra`` so the loader can warn about likely
    typos instead of failing.
    """

    model_config = ConfigDict(extra="allow")
    __pydantic_extra__: dict[str, JsonValue] = Field(init=False)

    temperature: Annotated[float, Field(ge=0, le=2)] | None = None
    top_p: Annotated[float, Field(gt=0, le=1)] | None = None
    max_tokens: Annotated[int, Field(gt=0)] | None = None
    seed: int | None = None


class ModelConfig(ATModel):
    provider: Annotated[str, StringConstraints(min_length=1)]
    name: Annotated[str, StringConstraints(min_length=1)]
    """Pin an exact model snapshot rather than a moving alias such as ``latest``."""
    params: ModelParams = Field(default_factory=ModelParams)


class ToolDeclaration(ATModel):
    """A tool the agent can call, as declared in ``agenttrust.yaml``."""

    name: ToolName
    description: str | None = None
    risk: RiskLevel
    side_effects: bool = False
    requires_confirmation: bool = False
    allowed_modes: tuple[ToolMode, ...] | None = None
    """Modes in which the tool may run; ``None`` means every mode."""
    input_schema: dict[str, JsonValue] | None = None


class Message(ATModel):
    role: Literal["user", "assistant", "system", "tool"]
    content: str
