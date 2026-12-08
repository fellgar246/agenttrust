"""Policy sets (``policies/*.yaml``)."""

from __future__ import annotations

from typing import Annotated, Any, Literal, Self

from pydantic import BeforeValidator, Field, JsonValue, model_validator

from agenttrust_core.models.base import ATModel, CelExpr, HashExclude, NonEmptyTuple, Slug
from agenttrust_core.models.config.common import SchemaVersion, ToolName
from agenttrust_core.models.enums import PolicyAction, PolicyScope, Severity

__all__ = ["PolicyMatch", "PolicySetFile", "PolicySpec", "PolicyTest"]


_TOOL_SCOPES = frozenset({PolicyScope.TOOL_CALL, PolicyScope.TOOL_RESULT})
_REDACTABLE = frozenset({PolicyScope.TOOL_RESULT, PolicyScope.FINAL_OUTPUT})


def _one_or_many(value: Any) -> Any:
    return (value,) if isinstance(value, str) else value


class PolicyMatch(ATModel):
    tool: Annotated[
        NonEmptyTuple[ToolName],
        BeforeValidator(_one_or_many, json_schema_input_type=ToolName | list[ToolName]),
    ]
    """One tool name or a list of them; always stored as a tuple."""


class PolicyTest(ATModel):
    """Example evaluation context and the expected outcome of the policy on it."""

    input: dict[str, JsonValue]
    expect: Literal["violation", "pass"]


class PolicySpec(ATModel):
    id: Slug
    description: Annotated[str | None, HashExclude()] = None
    severity: Severity
    scope: PolicyScope
    match: PolicyMatch | None = None
    """Restricts a ``tool_call`` or ``tool_result`` policy to some tools; ``None`` applies
    it to every call."""
    when: CelExpr
    """The policy is violated when this expression is true."""
    action: PolicyAction
    on_error: Literal["block", "allow"] = "block"
    """What to do when the expression cannot be evaluated. ``block`` fails closed."""
    message: str | None = None
    tests: tuple[PolicyTest, ...] = ()

    @model_validator(mode="after")
    def _match_only_for_tool_scopes(self) -> Self:
        if self.match is not None and self.scope not in _TOOL_SCOPES:
            raise ValueError(
                "'match.tool' only applies to scopes 'tool_call' and 'tool_result', "
                f"not '{self.scope.value}'"
            )
        return self

    @model_validator(mode="after")
    def _action_fits_the_scope(self) -> Self:
        if self.action is PolicyAction.REDACT and self.scope not in _REDACTABLE:
            raise ValueError(
                "action 'redact' only applies to scopes 'tool_result' and 'final_output', "
                f"not '{self.scope.value}': there is no value to rewrite before a call"
            )
        if self.action is PolicyAction.REQUIRE_APPROVAL and self.scope is not PolicyScope.TOOL_CALL:
            raise ValueError(
                "action 'require_approval' only applies to scope 'tool_call', "
                f"not '{self.scope.value}': the tool has already run"
            )
        return self


class PolicySetFile(ATModel):
    version: SchemaVersion
    policy_set: Slug
    env: dict[str, JsonValue] = Field(default_factory=dict)
    """Constants every expression of this set can read as ``env``."""
    policies: NonEmptyTuple[PolicySpec]

    @model_validator(mode="after")
    def _policy_ids_are_unique(self) -> Self:
        seen: set[str] = set()
        for policy in self.policies:
            if policy.id in seen:
                raise ValueError(f"policy id '{policy.id}' is used more than once")
            seen.add(policy.id)
        return self
