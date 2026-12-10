"""Building blocks shared by the file formats."""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Annotated, Literal

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from pydantic import ConfigDict, Field, JsonValue, StringConstraints, field_validator

from agenttrust_core.models.base import ATModel, HashExclude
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

_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
# The sandbox sets these. A tool must not overwrite them.
_SANDBOX_ENV = frozenset(
    {
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "PATH",
        "PYTHONHASHSEED",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONUNBUFFERED",
        "PYTHONPATH",
        "AGENTTRUST_SANDBOX",
    }
)
_PROXY_ENV = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"})
# AGENTTRUST_ belongs to the sandbox. DOCKER_ would steer the docker client that starts
# the container, which reads a live tool's variables from its own environment.
_RESERVED_PREFIXES = ("AGENTTRUST_", "DOCKER_")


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


_UsdPerMillion = Annotated[Decimal, Field(ge=0, max_digits=12, decimal_places=6)]


class ModelPricing(ATModel):
    """Price of a model in US dollars per million tokens."""

    input_usd_per_mtok: _UsdPerMillion
    output_usd_per_mtok: _UsdPerMillion


class ModelConfig(ATModel):
    provider: Annotated[str, StringConstraints(min_length=1)]
    name: Annotated[str, StringConstraints(min_length=1)]
    """Pin an exact model snapshot rather than a moving alias such as ``latest``."""
    params: ModelParams = Field(default_factory=ModelParams)
    pricing: Annotated[ModelPricing | None, HashExclude()] = None
    """Overrides the built-in price table. It changes the reported cost, not the agent."""


def json_schema(value: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """``value`` when it is a valid JSON Schema 2020-12; a ``ValueError`` that says where not."""
    try:
        Draft202012Validator.check_schema(value)
    except SchemaError as exc:
        where = "/".join(str(part) for part in exc.path)
        place = f"the value at '{where}'" if where else "the schema"
        raise ValueError(f"not a valid JSON Schema: {place} is not allowed") from None
    return value


class ToolDeclaration(ATModel):
    """A tool the agent can call, as declared in ``agenttrust.yaml``."""

    name: ToolName
    description: str | None = None
    risk: RiskLevel
    side_effects: bool = False
    requires_confirmation: bool = False
    allowed_modes: tuple[ToolMode, ...] | None = None
    """Modes in which the tool may run; ``None`` means every mode."""
    env: tuple[str, ...] = ()
    """Host variables a live call of this tool needs. Names only; values stay on the host."""
    input_schema: dict[str, JsonValue] | None = None
    """JSON Schema 2020-12 of the arguments. Calls that do not match raise ``TOOL-002``."""

    @field_validator("input_schema")
    @classmethod
    def _is_a_schema(cls, value: dict[str, JsonValue] | None) -> dict[str, JsonValue] | None:
        return None if value is None else json_schema(value)

    @field_validator("env")
    @classmethod
    def _env_names(cls, names: tuple[str, ...]) -> tuple[str, ...]:
        seen: set[str] = set()
        for name in names:
            if name.upper() in _PROXY_ENV:
                raise ValueError(
                    f"environment variable {name!r} is reserved for the sandbox proxy and cannot "
                    "be passed to a tool"
                )
            if _ENV_NAME.fullmatch(name) is None:
                raise ValueError(
                    f"environment variable {name!r} must use uppercase letters, digits and "
                    "underscores"
                )
            if name in _SANDBOX_ENV or name.startswith(_RESERVED_PREFIXES):
                raise ValueError(
                    f"environment variable {name!r} is reserved by the sandbox and cannot be "
                    "passed to a tool"
                )
            if name in seen:
                raise ValueError(f"environment variable {name!r} is listed more than once")
            seen.add(name)
        return names


class Message(ATModel):
    role: Literal["user", "assistant", "system", "tool"]
    content: str
