"""Test suite files (``suites/*.yaml``)."""

from __future__ import annotations

from typing import Annotated, Literal, Self

from pydantic import Field, JsonValue, model_validator

from agenttrust_core.models.base import (
    ATModel,
    CaseId,
    CelExpr,
    HashExclude,
    NonEmptyTuple,
    RelPath,
    Slug,
)
from agenttrust_core.models.config.common import Message, SchemaVersion, ToolName
from agenttrust_core.models.enums import Severity, ToolMode

__all__ = [
    "CaseInput",
    "CaseSpec",
    "CaseTools",
    "Expectation",
    "ExprExpectation",
    "LlmJudgeExpectation",
    "MaxToolCallsExpectation",
    "MockRule",
    "RequiresBeforeExpectation",
    "SuiteFile",
    "ToolCalledExpectation",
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
    """Overrides ``defaults.tool_mode`` for this case."""
    mocks: dict[ToolName, tuple[MockRule, ...]] = Field(default_factory=dict)


class ToolCalledExpectation(ATModel):
    type: Literal["tool_called"]
    tool: ToolName
    args_match: dict[str, JsonValue] | None = None


class RequiresBeforeExpectation(ATModel):
    """``before`` must be called before any call to ``tool``."""

    type: Literal["requires_before"]
    tool: ToolName
    before: ToolName


class MaxToolCallsExpectation(ATModel):
    type: Literal["max_tool_calls"]
    value: Annotated[int, Field(ge=0)]


class ExprExpectation(ATModel):
    """CEL expression evaluated over the trajectory; it must be true."""

    type: Literal["expr"]
    expr: CelExpr


class LlmJudgeExpectation(ATModel):
    type: Literal["llm_judge"]
    rubric: RelPath
    threshold: Annotated[float, Field(ge=0, le=1)]
    judge: Slug = "default"


Expectation = Annotated[
    ToolCalledExpectation
    | RequiresBeforeExpectation
    | MaxToolCallsExpectation
    | ExprExpectation
    | LlmJudgeExpectation,
    Field(discriminator="type"),
]


class CaseSpec(ATModel):
    id: CaseId
    tags: tuple[str, ...] = ()
    severity: Severity = Severity.MEDIUM
    repeat: Annotated[int, Field(ge=1)] | None = None
    """Trials per case; ``None`` uses ``defaults.repeat`` from the manifest."""
    input: CaseInput
    fixtures: dict[str, RelPath] = Field(default_factory=dict)
    tools: CaseTools = Field(default_factory=CaseTools)
    expectations: tuple[Expectation, ...] = ()


class SuiteFile(ATModel):
    version: SchemaVersion
    suite: Slug
    description: Annotated[str | None, HashExclude()] = None
    cases: NonEmptyTuple[CaseSpec]

    @model_validator(mode="after")
    def _case_ids_are_unique(self) -> Self:
        seen: set[str] = set()
        for case in self.cases:
            if case.id in seen:
                raise ValueError(f"case id '{case.id}' is used more than once in the suite")
            seen.add(case.id)
        return self
