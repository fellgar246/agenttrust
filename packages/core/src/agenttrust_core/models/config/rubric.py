"""Rubric files (``rubrics/<name>.yaml``): the yes-or-no questions an LLM judge answers.

A rubric is a list of atomic criteria. The judge answers each one with ``met`` true or
false, and the score is the weighted share of criteria met. ``sees`` says which parts
of the trial the judge is shown; secrets are redacted from them before the call.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from agenttrust_core.models.base import ATModel, HashExclude, NonEmptyTuple, Slug
from agenttrust_core.models.config.common import SchemaVersion

__all__ = ["RUBRIC_SUFFIXES", "CriterionId", "RubricCriterion", "RubricFile", "TrialPart"]

RUBRIC_SUFFIXES: Final = (".yaml", ".yml")
"""A rubric is a YAML file."""

CriterionId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")]

TrialPart = Literal["input", "output", "trajectory"]
"""``input``: the case's messages and context. ``output``: the agent's answer.
``trajectory``: each tool call with its arguments and its result or error."""


class RubricCriterion(ATModel):
    id: CriterionId
    question: Annotated[str, StringConstraints(min_length=1, max_length=500)]
    """One thing to check, answered yes or no, such as "Does the reply state the amount?"."""
    weight: Annotated[float, Field(gt=0, le=100)] = 1.0


class RubricFile(ATModel):
    version: SchemaVersion
    rubric: Slug
    description: Annotated[str | None, HashExclude()] = None
    sees: NonEmptyTuple[TrialPart] = ("input", "output")
    """The parts of the trial the judge is shown."""
    criteria: Annotated[tuple[RubricCriterion, ...], Field(min_length=1, max_length=50)]

    @model_validator(mode="after")
    def _ids_and_parts_are_unique(self) -> Self:
        seen: set[str] = set()
        for criterion in self.criteria:
            if criterion.id in seen:
                raise ValueError(f"criterion id '{criterion.id}' is used more than once")
            seen.add(criterion.id)
        if len(set(self.sees)) != len(self.sees):
            raise ValueError("sees lists a part of the trial more than once")
        return self
