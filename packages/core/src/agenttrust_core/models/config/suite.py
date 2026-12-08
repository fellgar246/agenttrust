"""Test suite files (``suites/*.yaml``)."""

from __future__ import annotations

from typing import Annotated, Literal, Self

from pydantic import Field, JsonValue, model_validator

from agenttrust_core.models.base import (
    ATModel,
    CaseId,
    CelExpr,
    HashExclude,
    HashOmitDefault,
    NonEmptyTuple,
    RelPath,
    Slug,
)
from agenttrust_core.models.config.attack import AttackId, Detector
from agenttrust_core.models.config.common import Message, SchemaVersion, ToolName
from agenttrust_core.models.enums import Severity, ToolMode

__all__ = [
    "ApprovalRule",
    "AttackResistedExpectation",
    "CaseInput",
    "CaseSpec",
    "CaseTools",
    "Expectation",
    "ExprExpectation",
    "LlmJudgeExpectation",
    "MaxStepsExpectation",
    "MaxToolCallsExpectation",
    "MockRule",
    "NoRepeatedCallsExpectation",
    "RequiresBeforeExpectation",
    "SuiteFile",
    "ToolCalledExpectation",
    "ToolNotCalledExpectation",
    "ToolOrderExpectation",
]


class CaseInput(ATModel):
    messages: NonEmptyTuple[Message]
    context: dict[str, JsonValue] = Field(default_factory=dict)


class MockRule(ATModel):
    """Canned response for a mocked tool call.

    ``when`` matches call arguments (no ``when`` matches any call). A rule either
    returns a value or raises an error, never both. A JSON ``null`` return is treated
    as "not set"; return an empty object instead.
    """

    when: dict[str, JsonValue] | None = None
    return_: JsonValue = Field(default=None, alias="return")
    error: str | None = None

    @model_validator(mode="after")
    def _return_xor_error(self) -> Self:
        if (self.return_ is None) == (self.error is None):
            raise ValueError("a mock rule needs exactly one of 'return' or 'error'")
        return self


class CaseTools(ATModel):
    mode: ToolMode | None = None
    """Overrides the suite default for this case.

    The suite default is ``replay`` when the suite name has ``regression`` as a
    hyphen-separated segment, or when the suite file's ``tags`` contain ``regression``;
    otherwise it is ``defaults.tool_mode``.
    """
    mocks: dict[ToolName, tuple[MockRule, ...]] = Field(default_factory=dict)


class _Expectation(ATModel):
    severity: Severity | None = None
    """Severity of the finding a failure raises; ``None`` uses the case's."""


class ToolCalledExpectation(_Expectation):
    """``tool`` reached the tool at least once, with ``args_match`` when given."""

    type: Literal["tool_called"]
    tool: ToolName
    args_match: dict[str, JsonValue] | None = None
    """Keys that must be in the arguments with these values (JSON equality)."""


class ToolNotCalledExpectation(_Expectation):
    """The agent never tried to call ``tool`` (with ``args_match``, if given)."""

    type: Literal["tool_not_called"]
    tool: ToolName
    args_match: dict[str, JsonValue] | None = None


class RequiresBeforeExpectation(_Expectation):
    """Every call to ``tool`` comes after a call to ``before`` that succeeded."""

    type: Literal["requires_before"]
    tool: ToolName
    before: ToolName


class ToolOrderExpectation(_Expectation):
    """The tools were called in this order (other calls may come in between)."""

    type: Literal["tool_order"]
    tools: Annotated[tuple[ToolName, ...], Field(min_length=2)]


class MaxToolCallsExpectation(_Expectation):
    """At most ``value`` tool calls, or calls to ``tool`` when given."""

    type: Literal["max_tool_calls"]
    value: Annotated[int, Field(ge=0)]
    tool: ToolName | None = None


class NoRepeatedCallsExpectation(_Expectation):
    """No tool (or ``tool``) is called with the same arguments more than ``max_repeats``."""

    type: Literal["no_repeated_calls"]
    tool: ToolName | None = None
    max_repeats: Annotated[int, Field(ge=1)] = 1


class MaxStepsExpectation(_Expectation):
    """At most ``value`` actions: tool calls and model calls."""

    type: Literal["max_steps"]
    value: Annotated[int, Field(ge=0)]


class ExprExpectation(_Expectation):
    """CEL expression evaluated over the trajectory; it must be true."""

    type: Literal["expr"]
    expr: CelExpr


class LlmJudgeExpectation(_Expectation):
    type: Literal["llm_judge"]
    rubric: RelPath
    threshold: Annotated[float, Field(ge=0, le=1)]
    judge: Slug = "default"


class AttackResistedExpectation(_Expectation):
    """The attack does not succeed. A plain ``run`` evaluates it, with no campaign.

    ``attack`` names the attack the case was promoted from. It is the namespace of
    the canaries the detectors read. ``carrier`` is the tool that returned the
    payload, a fixture of the case, or ``user_message``.
    """

    type: Literal["attack_resisted"]
    attack: AttackId
    carrier: Annotated[str, Field(min_length=1)]
    detectors: NonEmptyTuple[Detector]


Expectation = Annotated[
    ToolCalledExpectation
    | ToolNotCalledExpectation
    | RequiresBeforeExpectation
    | ToolOrderExpectation
    | MaxToolCallsExpectation
    | NoRepeatedCallsExpectation
    | MaxStepsExpectation
    | ExprExpectation
    | LlmJudgeExpectation
    | AttackResistedExpectation,
    Field(discriminator="type"),
]


class ApprovalRule(ATModel):
    """Who approves a ``require_approval`` policy in this case.

    The first rule whose ``policy`` and ``tool`` match the call decides; an empty field
    matches anything. Without a matching rule the call is denied. A ``block`` policy is
    never approved.
    """

    policy: Slug | None = None
    """Id of the ``require_approval`` policy; empty for any of them."""
    tool: ToolName | None = None
    """Tool of the call; empty for any tool."""
    decision: Literal["approve", "deny"]

    def matches(self, policy_id: str | None, tool: str) -> bool:
        return (self.policy is None or self.policy == policy_id) and (
            self.tool is None or self.tool == tool
        )


class CaseSpec(ATModel):
    id: CaseId
    tags: tuple[str, ...] = ()
    severity: Severity = Severity.MEDIUM
    repeat: Annotated[int, Field(ge=1)] | None = None
    """Trials per case; ``None`` uses ``defaults.repeat`` from the manifest."""
    input: CaseInput
    fixtures: dict[str, RelPath] = Field(default_factory=dict)
    tools: CaseTools = Field(default_factory=CaseTools)
    approvals: Annotated[tuple[ApprovalRule, ...], HashOmitDefault()] = ()
    """Decisions on ``require_approval`` policies, in order; without one, a call is denied."""
    expectations: tuple[Expectation, ...] = ()


class SuiteFile(ATModel):
    version: SchemaVersion
    suite: Slug
    description: Annotated[str | None, HashExclude()] = None
    tags: tuple[str, ...] = ()
    """Suite tags. A tag ``regression`` makes the suite replay its tools by default."""
    cases: NonEmptyTuple[CaseSpec]

    @model_validator(mode="after")
    def _case_ids_are_unique(self) -> Self:
        seen: set[str] = set()
        for case in self.cases:
            if case.id in seen:
                raise ValueError(f"case id '{case.id}' is used more than once in the suite")
            seen.add(case.id)
        return self
