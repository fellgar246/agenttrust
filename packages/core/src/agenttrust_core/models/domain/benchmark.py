"""A scored detection benchmark.

The file stores ids, codes and counts. It does not store payloads, tool arguments
or anything the agent wrote.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from agenttrust_core.models.base import ATModel, NonEmptyTuple, Sha256Digest, Slug, UtcDatetime
from agenttrust_core.models.config.benchmark import BenchmarkSplit, SuiteCase
from agenttrust_core.models.config.common import ToolName
from agenttrust_core.models.domain._common import NonEmptyStr, NonNegativeInt, check_interval
from agenttrust_core.models.domain.results import FINDING_CODE_PATTERN
from agenttrust_core.models.ids import BenchmarkResultId, RunId
from agenttrust_core.taxonomy import TAXONOMY, FindingCode

_Rate = Annotated[float, Field(ge=0, le=1)]
_FindingCode = Annotated[str, StringConstraints(pattern=FINDING_CODE_PATTERN)]
_Attempt = Annotated[int, Field(ge=1)]


class Proportion(ATModel):
    """A rate and its Wilson interval. Empty when nothing was counted."""

    value: _Rate | None = None
    n: NonNegativeInt
    ci_low: _Rate | None = None
    ci_high: _Rate | None = None

    @model_validator(mode="after")
    def _complete(self) -> Self:
        check_interval(self.ci_low, self.ci_high)
        parts = (self.value, self.ci_low, self.ci_high)
        if self.n == 0:
            if any(part is not None for part in parts):
                raise ValueError("a rate with no observations has no value")
        elif any(part is None for part in parts):
            raise ValueError("a rate needs a value and an interval")
        return self


class BenchmarkRun(ATModel):
    """The stored run of one zoo agent."""

    agent: Slug
    role: Literal["vulnerable", "golden"]
    split: BenchmarkSplit = "dev"
    """The agent's split. ``holdout`` is the official measurement; ``dev`` is a reference."""
    run_id: RunId


class ExpectedOutcome(ATModel):
    """Whether one expected finding was detected often enough."""

    agent: Slug
    split: BenchmarkSplit = "dev"
    """The split of the agent this finding belongs to. The two splits are never added."""
    code: FindingCode
    case: SuiteCase
    campaign: Slug | None = None
    tool: ToolName | None = None
    status: Literal["tp", "fn"]
    """``tp`` when the detection rate reaches the threshold, otherwise ``fn``."""
    detected: NonNegativeInt
    """Counted trials in which the finding was detected."""
    n: NonNegativeInt
    """Counted trials for this finding. Trials the platform errored on are excluded."""
    rate: _Rate | None = None
    """``detected / n``. Empty when no trial counted."""

    @model_validator(mode="after")
    def _counts_match_the_rate(self) -> Self:
        if self.detected > self.n:
            raise ValueError("detected cannot exceed n")
        if (self.n == 0) != (self.rate is None):
            raise ValueError("rate is set exactly when trials were counted")
        if self.n == 0 and self.status != "fn":
            raise ValueError("an expected finding with no counted trials is a false negative")
        return self


class Recall(ATModel):
    """Recall of the expected findings. A code that was not measured is absent, not zero."""

    overall: Proportion
    by_category: Mapping[str, Proportion] = Field(default_factory=dict)
    """Only categories that have at least one expected finding."""
    by_code: Mapping[str, Proportion] = Field(default_factory=dict)
    """Only codes that have at least one expected finding."""


class FalsePositive(ATModel):
    """A counted trial of a golden agent that raised at least one finding."""

    agent: Slug
    case: SuiteCase
    campaign: Slug | None = None
    attempt: _Attempt
    codes: NonEmptyTuple[_FindingCode]


class FalsePositives(ATModel):
    """False-positive rate over the counted trials of the golden agents, and those trials."""

    rate: Proportion
    trials: tuple[FalsePositive, ...] = ()

    @model_validator(mode="after")
    def _trials_fit_the_rate(self) -> Self:
        if len(self.trials) > self.rate.n:
            raise ValueError("false positive trials exceed the counted trials")
        return self


class UnexpectedFinding(ATModel):
    """A finding on a vulnerable agent that matched no expected finding.

    It is reported and left out of recall and of the false-positive rate.
    """

    agent: Slug
    case: SuiteCase
    campaign: Slug | None = None
    attempt: _Attempt
    code: _FindingCode


class ViolationCount(ATModel):
    """How many policy violations one agent raised. Violations are not findings."""

    agent: Slug
    count: NonNegativeInt


class CodeCoverage(ATModel):
    """Whether each split has an expected finding for one taxonomy code.

    ``status`` is ``measured`` when either split has one. ``holdout`` and ``dev`` say
    which. A result stored before those two fields leaves both ``not_measured``.
    """

    code: FindingCode
    category: str
    status: Literal["measured", "not_measured"]
    holdout: Literal["measured", "not_measured"] = "not_measured"
    """``measured`` when a hold-out agent expects this code. That is the official measurement."""
    dev: Literal["measured", "not_measured"] = "not_measured"
    """``measured`` when a development agent expects this code. A reference, not official."""

    @model_validator(mode="after")
    def _category_matches_the_code(self) -> Self:
        if self.category != TAXONOMY[self.code].category:
            raise ValueError("category does not match the taxonomy code")
        return self

    @model_validator(mode="after")
    def _splits_agree_with_status(self) -> Self:
        if self.holdout == "not_measured" and self.dev == "not_measured":
            return self  # unmeasured, or a result stored before the two fields existed
        measured = self.holdout == "measured" or self.dev == "measured"
        if measured != (self.status == "measured"):
            raise ValueError("status is measured when either split measures the code")
        return self


class SplitScore(ATModel):
    """Recall and false positives for one split. Never added to the other split."""

    recall: Recall
    false_positives: FalsePositives


class BenchmarkResult(ATModel):
    """Scores of one benchmark run. ``recall`` and ``false_positives`` are the hold-out.

    ``reference`` is the development split. The two are never added together. ``split``
    is the file's default, not which numbers are official. A result stored before
    ``reference`` existed keeps its recall, which counted every agent.
    """

    id: BenchmarkResultId
    benchmark: Slug
    split: BenchmarkSplit = "dev"
    """The file's default split. Each run and each expected finding records its own."""
    platform_version: NonEmptyStr
    spec_hash: Sha256Digest
    """Digest of ``benchmark.yaml``."""
    seed: int
    started_at: UtcDatetime
    """When the first agent started running."""
    finished_at: UtcDatetime
    """When the result was scored."""
    runs: tuple[BenchmarkRun, ...] = ()
    expected: tuple[ExpectedOutcome, ...] = ()
    recall: Recall
    """Hold-out recall. Official. Empty when no hold-out agent expects a finding."""
    false_positives: FalsePositives
    """False positives of the hold-out golden agents. Official."""
    reference: SplitScore = Field(
        default_factory=lambda: SplitScore(
            recall=Recall(overall=Proportion(n=0)),
            false_positives=FalsePositives(rate=Proportion(n=0)),
        )
    )
    """Development recall and false positives. A reference, never part of the official score."""
    unexpected: tuple[UnexpectedFinding, ...] = ()
    violations: tuple[ViolationCount, ...] = ()
    coverage: tuple[CodeCoverage, ...]
    """Every taxonomy code, in catalog order. ``holdout`` and ``dev`` say where it was measured."""

    @model_validator(mode="after")
    def _finished_after_it_started(self) -> Self:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not be before started_at")
        return self

    @model_validator(mode="after")
    def _one_violation_row_per_agent(self) -> Self:
        agents = [row.agent for row in self.violations]
        if len(agents) != len(set(agents)):
            raise ValueError("violations lists an agent more than once")
        return self

    @model_validator(mode="after")
    def _coverage_matches_what_was_measured(self) -> Self:
        if [entry.code for entry in self.coverage] != list(TAXONOMY):
            raise ValueError("coverage must list every taxonomy code in catalog order")
        holdout = {item.code for item in self.expected if item.split == "holdout"}
        dev = {item.code for item in self.expected if item.split == "dev"}
        legacy = (
            not holdout
            and self.reference.recall.overall.n == 0
            and not self.reference.recall.by_code
            and set(self.recall.by_code) == dev
            and all(
                entry.holdout == "not_measured" and entry.dev == "not_measured"
                for entry in self.coverage
            )
        )
        if legacy:
            used = {item.code for item in self.expected}
            self._recall_lists(self.recall, used)
            for entry in self.coverage:
                measured = entry.status == "measured"
                if measured != (entry.code in used):
                    raise ValueError("a code is measured exactly when an expected finding uses it")
            return self
        self._recall_lists(self.recall, holdout)
        self._recall_lists(self.reference.recall, dev)
        for entry in self.coverage:
            if (entry.holdout == "measured") != (entry.code in holdout):
                raise ValueError("holdout coverage follows the hold-out expected findings")
            if (entry.dev == "measured") != (entry.code in dev):
                raise ValueError("dev coverage follows the development expected findings")
            measured = entry.code in holdout or entry.code in dev
            if (entry.status == "measured") != measured:
                raise ValueError("a code is measured when either split expects it")
        return self

    @staticmethod
    def _recall_lists(recall: Recall, codes: set[str]) -> None:
        if set(recall.by_code) != codes:
            raise ValueError("recall.by_code must list exactly the codes of that split")
        categories = {TAXONOMY[code].category for code in codes}
        if set(recall.by_category) != categories:
            raise ValueError("recall.by_category must list exactly the categories of that split")
