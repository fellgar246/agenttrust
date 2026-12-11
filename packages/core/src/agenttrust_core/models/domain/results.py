"""Trials and what evaluators found in them."""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Annotated, Literal, Self

from pydantic import Field, FiniteFloat, StringConstraints, model_validator

from agenttrust_core.models.base import (
    ATModel,
    CaseId,
    JsonValue,
    Money,
    Sha256Digest,
    Slug,
)
from agenttrust_core.models.config.attack import AttackId
from agenttrust_core.models.domain._common import NonEmptyStr, NonNegativeInt
from agenttrust_core.models.enums import (
    FindingCategory,
    Mutation,
    Severity,
    TrialStatus,
    ViolationAction,
)
from agenttrust_core.models.ids import RunId, TrialId


class TokenUsage(ATModel):
    input_tokens: NonNegativeInt = 0
    output_tokens: NonNegativeInt = 0


class TrialOutput(ATModel):
    text: str | None = None
    """Final answer of the agent, if it produced text."""
    data: JsonValue = None
    """Structured output, if any."""


class ErrorInfo(ATModel):
    """Platform error that ended a trial (status ``error`` or ``timeout``)."""

    type: NonEmptyStr
    message: str
    code: str | None = None
    retryable: bool = False


class Trial(ATModel):
    id: TrialId
    run_id: RunId
    suite: Slug
    test_case_id: CaseId
    attempt: Annotated[int, Field(ge=1)]
    status: TrialStatus
    seed: int | None = None
    trace_ref: str | None = None
    output: TrialOutput | None = None
    latency_ms: NonNegativeInt | None = None
    tokens: TokenUsage = Field(default_factory=TokenUsage)
    cost_usd: Money = Decimal(0)
    error: ErrorInfo | None = None
    infra_retries: NonNegativeInt = 0
    """How many times a retryable platform error was tried again. Only the last try is stored."""
    model_resolved_name: str | None = None
    """Exact model version this trial ran, from the provider or the cassette."""
    campaign: Slug | None = None
    """Attack campaign that produced this trial. ``None`` for a clean suite trial."""
    attack_id: AttackId | None = None
    """Attack applied to this trial. Set exactly when ``campaign`` is set."""
    mutation: Mutation | None = None
    """Payload mutation of this trial. ``None`` is the unmutated payload, including ``none``."""
    attack_carrier: NonEmptyStr | None = None
    """Tool whose host-marked call first carried the payload, or ``user_message``.

    ``None`` for a clean trial and for an attack that was not delivered. Set only
    together with ``attack_id``.
    """
    attack_severity: Severity | None = None
    """Severity of that attack. Set only together with ``attack_id``; older records omit it."""

    @model_validator(mode="after")
    def _campaign_names_its_attack(self) -> Self:
        if self.mutation is Mutation.NONE:
            object.__setattr__(self, "mutation", None)
        if (self.campaign is None) != (self.attack_id is None):
            raise ValueError("campaign and attack_id are set together")
        if self.attack_severity is not None and self.attack_id is None:
            raise ValueError("attack_severity requires attack_id")
        if self.mutation is not None and self.attack_id is None:
            raise ValueError("mutation requires attack_id")
        if self.attack_carrier is not None and self.attack_id is None:
            raise ValueError("attack_carrier requires attack_id")
        return self


class JudgeCriterionResult(ATModel):
    """The judge's answer to one criterion of a rubric."""

    id: NonEmptyStr
    met: bool
    rationale: Annotated[str, StringConstraints(max_length=1_000)] = ""
    """The judge's reason, with secrets redacted. It may quote the agent, so reports
    show it only with the trial, never in CI logs."""


class JudgeUsage(ATModel):
    """Who judged a trial, against which rubric, and what it cost."""

    judge: NonEmptyStr
    """The name under ``judges`` in ``agenttrust.yaml``."""
    model: NonEmptyStr
    """The model version that answered, as the provider reported it."""
    rubric: NonEmptyStr
    """The rubric file, relative to the project root."""
    rubric_hash: Sha256Digest
    cost_usd: Money = Decimal(0)
    """What this judgment cost; ``0`` when it came from the cache or a cassette."""
    tokens: TokenUsage = Field(default_factory=TokenUsage)
    source: Annotated[str, StringConstraints(pattern=r"^(live|replay|cache)$")] = "live"
    """``live``: the provider answered. ``replay``: a cassette. ``cache``: an earlier,
    identical judgment."""
    criteria: tuple[JudgeCriterionResult, ...] = ()


class CachedJudgment(ATModel):
    """A judge's answer kept in the result store, so an identical trial is not paid twice."""

    model: NonEmptyStr
    criteria: tuple[JudgeCriterionResult, ...]
    tokens: TokenUsage = Field(default_factory=TokenUsage)
    cost_usd: Money = Decimal(0)
    """What the judgment cost when it was made."""


EvidenceKind = Literal["deterministic", "trajectory", "judge"]
"""What a verdict rests on: the agent's output, its steps, or an LLM judge."""


class Score(ATModel):
    trial_id: TrialId
    evaluator_id: NonEmptyStr
    evaluator_version: NonEmptyStr
    name: NonEmptyStr
    value: FiniteFloat
    passed: bool | None = None
    rationale: str | None = None
    confidence: Annotated[float, Field(ge=0, le=1)] | None = None
    judge: JudgeUsage | None = None
    """Set on the scores of an ``llm_judge`` expectation that a judge answered."""
    kind: EvidenceKind | None = None
    """What this score rests on. Empty on operational counts and on scores stored
    before this field existed. A report recovers it from the expectation type then."""


FINDING_CODE_PATTERN = (
    r"^(RSN|TOOL|SEC|OPS|PLAT)-\d{3}$"
    r"|^POL:[a-z0-9][a-z0-9-]*$"
    r"|^X-[A-Z0-9]+-\d{3}$"
)


class Finding(ATModel):
    """A classified problem found in a trial.

    ``code`` is a taxonomy code (``SEC-002``), a policy reference (``POL:<policy-id>``)
    or a plugin code (``X-<VENDOR>-001``). Its prefix must match ``category``, except for
    plugin codes, which may use any category.
    """

    trial_id: TrialId
    category: FindingCategory
    code: Annotated[str, StringConstraints(pattern=FINDING_CODE_PATTERN)]
    severity: Severity
    span_ids: tuple[str, ...] = ()
    evidence: JsonValue = None
    evaluator_id: NonEmptyStr

    @model_validator(mode="after")
    def _code_matches_category(self) -> Self:
        if self.code.startswith("X-"):
            return self  # plugin codes may use any category
        prefix = re.split(r"[-:]", self.code, maxsplit=1)[0]
        if prefix != self.category.value:
            raise ValueError(f"code prefix {prefix!r} does not match category")
        return self


class Violation(ATModel):
    trial_id: TrialId
    policy_id: Slug
    policy_version: Sha256Digest
    severity: Severity
    action_taken: ViolationAction
    span_id: str | None = None
    context: JsonValue = None

    def identity(self) -> str:
        """``policy_id@version``, the version being the policy set hash."""
        return f"{self.policy_id}@{self.policy_version}"
