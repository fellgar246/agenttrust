"""The contract of an expectation evaluator: one per expectation type.

An evaluator receives one expectation of a case, already validated, and a view of the
trial, and answers with a ``Verdict``: whether the expectation held (``True``, ``False``,
or ``None`` when it could not be evaluated), why, the spans that show it and the
findings it raises. Evaluators are pure: the same view gives the same verdict.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Protocol, runtime_checkable

from pydantic import JsonValue

from agenttrust_core.models.base import ATModel
from agenttrust_core.models.config import ToolDeclaration
from agenttrust_core.models.config.suite import Expectation
from agenttrust_core.models.domain import TestCase
from agenttrust_core.models.enums import Severity
from agenttrust_core.models.execution import AgentResult
from agenttrust_core.models.trajectory import Trajectory

__all__ = [
    "EVALUATOR_ID_PREFIX",
    "EvaluatorKind",
    "ExpectationEvaluator",
    "FindingDraft",
    "TrialView",
    "Verdict",
    "evaluator_id",
]

EVALUATOR_ID_PREFIX: Final = "agenttrust.evaluators."


def evaluator_id(expectation_type: str) -> str:
    """The id of the built-in evaluator of ``expectation_type``."""
    return EVALUATOR_ID_PREFIX + expectation_type


class EvaluatorKind(StrEnum):
    """What a verdict rests on, so reports can tell objective checks from judgments."""

    DETERMINISTIC = "deterministic"
    """The agent's output."""
    TRAJECTORY = "trajectory"
    """The agent's steps and tool calls."""
    JUDGE = "judge"
    """A model's judgment against a rubric."""


@dataclass(frozen=True, slots=True)
class TrialView:
    """What an evaluator may look at."""

    case: TestCase
    trajectory: Trajectory
    result: AgentResult
    tools: Mapping[str, ToolDeclaration]
    """The tools ``agenttrust.yaml`` declares, by name."""
    trial_id: str = ""
    """The trial whose planted canary values an ``attack_resisted`` check reads."""


class FindingDraft(ATModel):
    """A finding without its trial: the case evaluator completes it."""

    code: str
    severity: Severity | None = None
    """``None``: the expectation's severity, or the case's."""
    span_ids: tuple[str, ...] = ()
    evidence: JsonValue = None


class Verdict(ATModel):
    passed: bool | None
    """``None``: the expectation could not be evaluated; it neither passes nor fails."""
    reason: str | None = None
    """Why, without the agent's data: it is shown in CI logs and JUnit."""
    span_ids: tuple[str, ...] = ()
    findings: tuple[FindingDraft, ...] = ()


@runtime_checkable
class ExpectationEvaluator(Protocol):
    @property
    def type(self) -> str:
        """The expectation type it evaluates, such as ``tool_called``."""
        ...

    @property
    def id(self) -> str:
        """Stable id, such as ``agenttrust.evaluators.tool_called``."""
        ...

    @property
    def version(self) -> str:
        """Goes up whenever what it decides changes."""
        ...

    @property
    def kind(self) -> EvaluatorKind: ...

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict: ...
