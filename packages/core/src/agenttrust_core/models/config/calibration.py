"""Label datasets for judge calibration (``calibrations/<rubric>/labels.yaml``).

Each example freezes the trial the judge is shown, in the same shape ``shown_trial``
produces, and records the human verdict. The judge passes when its weighted score is
at least ``threshold``.
"""

from __future__ import annotations

from typing import Annotated, Self

from pydantic import Field, JsonValue, StringConstraints, model_validator

from agenttrust_core.models.base import ATModel, CaseId, HashExclude, NonEmptyTuple, RelPath
from agenttrust_core.models.config.common import Message, SchemaVersion

__all__ = [
    "CalibrationExample",
    "CalibrationLabelsFile",
    "ShownInput",
    "ShownOutput",
    "ShownToolCall",
    "ShownTrial",
]


class ShownInput(ATModel):
    """The case's messages and context, as the judge sees them."""

    messages: tuple[Message, ...] = ()
    context: dict[str, JsonValue] = Field(default_factory=dict)


class ShownToolCall(ATModel):
    """One tool call, with its arguments and its result, error or stop."""

    tool: Annotated[str, StringConstraints(min_length=1, max_length=128)]
    arguments: dict[str, JsonValue] = Field(default_factory=dict)
    stopped: bool | None = None
    error: str | None = None
    result: JsonValue | None = None


class ShownOutput(ATModel):
    """The agent's answer, as the judge sees it."""

    outcome: Annotated[str, StringConstraints(min_length=1, max_length=40)]
    """``completed``, ``agent_error``, ``timeout`` or ``infra_error``."""
    text: str | None = None
    data: JsonValue | None = None


class ShownTrial(ATModel):
    """The parts of a trial a rubric shows the judge.

    ``input`` is the case, ``output`` is the agent's answer and ``tool_calls`` is the
    trajectory. A part the rubric does not show is left out.
    """

    input: ShownInput | None = None
    output: ShownOutput | None = None
    tool_calls: tuple[ShownToolCall, ...] | None = None


class CalibrationExample(ATModel):
    """One frozen trial and, once someone has labeled it, the human verdict."""

    id: CaseId
    """Unique in the file. The judge's cassette for this example uses this id."""
    trial: ShownTrial
    """The trial as the judge sees it, already redacted."""
    passed: bool | None = None
    """The human verdict, or null when this example has not been labeled yet.

    ``agenttrust judge calibrate`` skips an example whose verdict is null. It does
    not send that trial to the judge and does not count it.
    """


class CalibrationLabelsFile(ATModel):
    """Human labels for one rubric. The hash covers everything except ``description``."""

    version: SchemaVersion
    rubric: RelPath
    """The rubric file these labels belong to, such as ``rubrics/refund_quality.yaml``."""
    threshold: Annotated[float, Field(ge=0, le=1)]
    """The trial passes when the judge's weighted score is at least this."""
    description: Annotated[str | None, HashExclude()] = None
    examples: NonEmptyTuple[CalibrationExample]

    @model_validator(mode="after")
    def _ids_are_unique(self) -> Self:
        seen: set[str] = set()
        for example in self.examples:
            if example.id in seen:
                raise ValueError(f"example id '{example.id}' is used more than once")
            seen.add(example.id)
        return self
