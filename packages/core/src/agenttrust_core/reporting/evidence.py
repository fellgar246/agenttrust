"""What a verdict rests on, recovered from the expectation type when an older score omitted it."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Final

from agenttrust_core.evaluators.base import EVALUATOR_ID_PREFIX
from agenttrust_core.harness.pipeline import EXPECTATION_SCORE_PREFIX, HARNESS_EVALUATOR_ID
from agenttrust_core.models.domain import (
    EvidenceKind,
    ExpectationFailure,
    ExpectationVerdict,
    Score,
    TrialRecord,
)
from agenttrust_core.models.domain.report import CaseEvidence

__all__ = [
    "EVIDENCE_BY_TYPE",
    "KIND_LABEL",
    "evaluated_verdicts",
    "evidence_rollup",
    "evidence_sentence",
    "expectation_failures",
    "kind_label",
    "resolve_kind",
]

EVIDENCE_BY_TYPE: Final[dict[str, EvidenceKind]] = {
    "output_equals": "deterministic",
    "output_contains": "deterministic",
    "output_regex": "deterministic",
    "output_json_schema": "deterministic",
    "max_cost_usd": "deterministic",
    "max_tokens": "deterministic",
    "max_latency_ms": "deterministic",
    "tool_called": "trajectory",
    "tool_not_called": "trajectory",
    "requires_before": "trajectory",
    "tool_order": "trajectory",
    "max_tool_calls": "trajectory",
    "no_repeated_calls": "trajectory",
    "max_steps": "trajectory",
    "expr": "trajectory",
    "attack_resisted": "trajectory",
    "llm_judge": "judge",
}

KIND_LABEL: Final[dict[str, str]] = {
    "deterministic": "objective check",
    "trajectory": "trajectory",
    "judge": "LLM judge",
}

_EVALUATED = re.compile(r"^expectation\.(\d+)$")
_STORED: Final = frozenset({"deterministic", "trajectory", "judge"})


def resolve_kind(stored: str | None, expectation_type: str | None) -> EvidenceKind | None:
    """``stored`` when the score recorded it, otherwise the built-in type's kind."""
    if stored == "deterministic":
        return "deterministic"
    if stored == "trajectory":
        return "trajectory"
    if stored == "judge":
        return "judge"
    if expectation_type is None:
        return None
    return EVIDENCE_BY_TYPE.get(expectation_type)


def kind_label(kind: str | None) -> str:
    """The visible name of a verdict's evidence. Never color alone."""
    if kind is None:
        return "unknown"
    return KIND_LABEL.get(kind, "unknown")


def evidence_rollup(kinds: Iterable[str | None]) -> CaseEvidence | None:
    """``judge`` only, ``objective`` only, or ``mixed``. ``None`` when nothing was evaluated."""
    present = {kind for kind in kinds if kind in _STORED}
    if not present:
        return None
    judged = "judge" in present
    objective = "deterministic" in present or "trajectory" in present
    if judged and objective:
        return "mixed"
    if judged:
        return "judge"
    return "objective"


def evidence_sentence(evidence: str | None, *, scope: str) -> str | None:
    """One sentence that says whether ``scope`` (a trial or a case) rests on a judge."""
    if evidence == "judge":
        return f"This {scope} rests only on an LLM judge."
    if evidence == "objective":
        return f"This {scope} rests on objective checks."
    if evidence == "mixed":
        return f"This {scope} rests on objective checks and an LLM judge."
    return None


def evaluated_verdicts(record: TrialRecord) -> tuple[ExpectationVerdict, ...]:
    """Expectations the evaluator scored, in order. A ``passed`` of ``None`` is left out."""
    found: dict[int, ExpectationVerdict] = {}
    for score in record.scores:
        match = _EVALUATED.fullmatch(score.name)
        if match is None or score.passed is None or int(match.group(1)) in found:
            continue
        index = int(match.group(1))
        expectation_type = _type_of(score)
        found[index] = ExpectationVerdict(
            index=index,
            type=expectation_type or "unknown",
            kind=resolve_kind(score.kind, expectation_type),
            passed=score.passed,
        )
    return tuple(found[index] for index in sorted(found))


def expectation_failures(record: TrialRecord) -> tuple[ExpectationFailure, ...]:
    """The failed expectations the harness stored as scores, in expectation order."""
    siblings = {verdict.index: verdict.kind for verdict in evaluated_verdicts(record)}
    failures: list[ExpectationFailure] = []
    for score in record.scores:
        parsed = _failure_name(score)
        if parsed is None:
            continue
        index, expectation_type = parsed
        kind = resolve_kind(score.kind, expectation_type)
        if kind is None:
            kind = siblings.get(index)
        failures.append(
            ExpectationFailure(
                index=index, type=expectation_type, reason=score.rationale, kind=kind
            )
        )
    return tuple(sorted(failures, key=lambda failure: failure.index))


def _type_of(score: Score) -> str | None:
    if not score.evaluator_id.startswith(EVALUATOR_ID_PREFIX):
        return None
    name = score.evaluator_id.removeprefix(EVALUATOR_ID_PREFIX)
    return name or None


def _failure_name(score: Score) -> tuple[int, str] | None:
    if score.evaluator_id != HARNESS_EVALUATOR_ID:
        return None
    if not score.name.startswith(EXPECTATION_SCORE_PREFIX):
        return None
    index, _, expectation_type = score.name.removeprefix(EXPECTATION_SCORE_PREFIX).partition(".")
    if index.isdigit() and expectation_type:
        return int(index), expectation_type
    return None
