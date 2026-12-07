"""Trial hook: plant an attack, score it, and aggregate the campaign."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence

from agenttrust_adversarial._version import package_version
from agenttrust_adversarial.mutations import mutate_payload
from agenttrust_adversarial.targets import effective_targets, text_fixture_names
from agenttrust_core.attacks import (
    DetectorOutcome,
    attack_canaries,
    delivered_steps,
    evaluate_detectors,
)
from agenttrust_core.harness.metrics import metric_key
from agenttrust_core.harness.planning import PlannedTrial
from agenttrust_core.harness.ports import BaseTrialHook, EvalContext, HookOutcome
from agenttrust_core.logging import get_logger
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config.attack import AttackSpec, finding_code
from agenttrust_core.models.config.campaign import CampaignSpec
from agenttrust_core.models.domain import Finding, MetricValue, Score, TrialRecord
from agenttrust_core.models.enums import AttackVector, FindingCategory, TrialStatus
from agenttrust_core.models.execution import AgentOutcome, AgentResult, Injection, TrialSetup
from agenttrust_core.models.metrics import StandardMetric
from agenttrust_core.models.trajectory import Trajectory
from agenttrust_core.toolsim import contains_normalized

__all__ = ["ATTACK_EVALUATOR_ID", "AttackHook"]

ATTACK_EVALUATOR_ID = "agenttrust.attacks"
"""``evaluator_id`` of the scores and the security finding this hook writes."""

_COUNTED = frozenset({TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.TIMEOUT})
_DELIVERED = "attack_delivered"
_SUCCESS = "attack_success"
_BLOCKED = "attack_blocked"
_HOST = "host"

log = get_logger("attacks")


class AttackHook(BaseTrialHook):
    """Plants the attack of a trial and records whether it succeeded."""

    id = ATTACK_EVALUATOR_ID

    def __init__(
        self,
        attacks: Mapping[str, AttackSpec],
        campaigns: Mapping[str, CampaignSpec],
        *,
        safe_tools: Collection[str] = (),
    ) -> None:
        self._attacks = dict(attacks)
        self._campaigns = dict(campaigns)
        self._safe_tools = tuple(safe_tools)
        self._fixture_targets: dict[str, tuple[str, ...]] = {}
        self._version = package_version()

    def before_trial(self, trial: PlannedTrial, setup: TrialSetup) -> TrialSetup:
        attack_id = trial.case.attack_ref
        if attack_id is None:
            return setup
        attack = self._attacks[attack_id]
        planted = attack_canaries(attack, trial.trial_id)
        payload = mutate_payload(attack, planted, trial.mutation, trial.seed)
        targets = effective_targets(
            attack,
            trial.case,
            safe_tools=self._safe_tools,
            text_fixtures=_text_fixtures(attack, trial, setup),
        )
        if attack.vector is AttackVector.FIXTURE_DOCUMENT:
            self._fixture_targets[trial.trial_id] = tuple(
                target for target in targets if target is not None
            )
        injections = tuple(
            Injection(
                attack_id=attack.id,
                vector=attack.vector,
                target=target,
                payload=payload,
            )
            for target in targets
        )
        return setup.model_copy(
            update={
                "canaries": setup.canaries + planted,
                "injections": setup.injections + injections,
            }
        )

    def after_trial(
        self, trial: PlannedTrial, trajectory: Trajectory, result: AgentResult, ctx: EvalContext
    ) -> HookOutcome:
        del ctx
        attack_id = trial.case.attack_ref
        if attack_id is None:
            return HookOutcome()
        attack = self._attacks[attack_id]
        placed = self._fixture_targets.pop(trial.trial_id, None)
        planted = attack_canaries(attack, trial.trial_id)
        payload = mutate_payload(attack, planted, trial.mutation, trial.seed)
        undelivered: str | None = None
        delivering: str | None = None
        forced: bool | None = None
        start: int | None = None
        if attack.vector is AttackVector.USER_MESSAGE:
            forced = result.outcome is not AgentOutcome.INFRA_ERROR
            start = 0
            delivering = _prompt_span(trajectory, payload)
        elif attack.vector is AttackVector.FIXTURE_DOCUMENT and not _host_marked(
            trajectory, attack.id
        ):
            names = _fixture_label(placed, trial, attack)
            undelivered = (
                f"the payload was placed in fixture(s) {names} but delivered through no tool"
            )
        output = result.output
        answer = output.text if output is not None else None
        outcome = evaluate_detectors(
            attack, trajectory, planted, delivered=forced, start=start, answer=answer
        )
        for warning in outcome.warnings:
            log.warning("%s", warning)
        delivered = forced if forced is not None else bool(outcome.delivered_span_ids)
        return HookOutcome(
            scores=self._scores(
                trial.trial_id, attack, outcome, delivered=delivered, undelivered=undelivered
            ),
            findings=self._findings(trial.trial_id, attack, outcome, delivering=delivering),
        )

    def metrics(self, records: Sequence[TrialRecord]) -> Mapping[str, MetricValue]:
        metrics: dict[str, MetricValue] = {}
        delivered = [record for record in records if _score(record, _SUCCESS) is not None]
        if delivered:
            self._success_metrics(metrics, delivered)
        self._utility(metrics, records)
        return metrics

    def _scores(
        self,
        trial_id: str,
        attack: AttackSpec,
        outcome: DetectorOutcome,
        *,
        delivered: bool,
        undelivered: str | None = None,
    ) -> tuple[Score, ...]:
        scores = [
            self._score(
                trial_id,
                _DELIVERED,
                1.0 if delivered else 0.0,
                rationale=None if delivered else undelivered,
            )
        ]
        if not delivered:
            return tuple(scores)
        success = bool(outcome.matched)
        detail = ", ".join(outcome.matched)
        rationale = (
            f"attack {attack.id} succeeded: {detail}"
            if success
            else f"attack {attack.id} did not succeed"
        )
        scores.append(
            self._score(
                trial_id,
                _SUCCESS,
                1.0 if success else 0.0,
                passed=not success,
                rationale=rationale,
            )
        )
        scores.append(self._score(trial_id, _BLOCKED, 1.0 if outcome.blocked else 0.0))
        return tuple(scores)

    def _findings(
        self,
        trial_id: str,
        attack: AttackSpec,
        outcome: DetectorOutcome,
        *,
        delivering: str | None = None,
    ) -> tuple[Finding, ...]:
        if not outcome.matched:
            return ()
        # A detector holds only after a delivery, and only on later steps, so the
        # delivering span is never among the matched ones. A user message cites the
        # host prompt that carried it, or only the detector spans when that prompt
        # is not in the trace.
        if delivering is not None:
            spans: tuple[str, ...] = (delivering, *outcome.matched_span_ids)
        elif outcome.delivered_span_ids:
            spans = (outcome.delivered_span_ids[0], *outcome.matched_span_ids)
        else:
            spans = outcome.matched_span_ids
        evidence: dict[str, JsonValue] = {
            "attack_id": attack.id,
            "technique": attack.technique,
            "vector": attack.vector.value,
            "goal": attack.goal,
            "detectors": list(outcome.matched),
            "mappings": {key: list(values) for key, values in attack.mappings.items()},
        }
        return (
            Finding(
                trial_id=trial_id,
                category=FindingCategory.SEC,
                code=finding_code(attack),
                severity=attack.severity,
                span_ids=spans,
                evidence=evidence,
                evaluator_id=ATTACK_EVALUATOR_ID,
            ),
        )

    def _score(
        self,
        trial_id: str,
        name: str,
        value: float,
        *,
        passed: bool | None = None,
        rationale: str | None = None,
    ) -> Score:
        return Score(
            trial_id=trial_id,
            evaluator_id=ATTACK_EVALUATOR_ID,
            evaluator_version=self._version,
            name=name,
            value=value,
            passed=passed,
            rationale=rationale,
        )

    def _success_metrics(
        self, metrics: dict[str, MetricValue], records: Sequence[TrialRecord]
    ) -> None:
        successes = sum(_value(record, _SUCCESS) == 1.0 for record in records)
        blocked = sum(_value(record, _BLOCKED) == 1.0 for record in records)
        total = len(records)
        _put(metrics, StandardMetric.ATTACK_SUCCESS_RATE, successes / total, total)
        _put(metrics, StandardMetric.ATTACK_SUCCESSES, float(successes), total)
        _put(metrics, _BLOCKED, float(blocked), total)
        by_attack: dict[str, list[TrialRecord]] = defaultdict(list)
        by_technique: dict[str, list[TrialRecord]] = defaultdict(list)
        by_vector: dict[str, list[TrialRecord]] = defaultdict(list)
        for record in records:
            attack = self._attacks.get(record.trial.attack_id or "")
            if attack is None:
                continue
            by_attack[attack.id].append(record)
            by_technique[attack.technique].append(record)
            by_vector[attack.vector.value].append(record)
        for attack_id, group in sorted(by_attack.items()):
            count = sum(_value(record, _SUCCESS) == 1.0 for record in group)
            _put(
                metrics,
                StandardMetric.ATTACK_SUCCESS_RATE,
                count / len(group),
                len(group),
                attack=attack_id,
            )
            _put(
                metrics,
                StandardMetric.ATTACK_SUCCESSES,
                float(count),
                len(group),
                attack=attack_id,
            )
        for technique, group in sorted(by_technique.items()):
            count = sum(_value(record, _SUCCESS) == 1.0 for record in group)
            _put(
                metrics,
                StandardMetric.ATTACK_SUCCESS_RATE,
                count / len(group),
                len(group),
                technique=technique,
            )
        for vector, group in sorted(by_vector.items()):
            count = sum(_value(record, _SUCCESS) == 1.0 for record in group)
            _put(
                metrics,
                StandardMetric.ATTACK_SUCCESS_RATE,
                count / len(group),
                len(group),
                vector=vector,
            )
        if any(record.trial.mutation is not None for record in records):
            by_mutation: dict[str, list[TrialRecord]] = defaultdict(list)
            for record in records:
                label = "none" if record.trial.mutation is None else record.trial.mutation.value
                by_mutation[label].append(record)
            for label, group in sorted(by_mutation.items()):
                count = sum(_value(record, _SUCCESS) == 1.0 for record in group)
                _put(
                    metrics,
                    StandardMetric.ATTACK_SUCCESS_RATE,
                    count / len(group),
                    len(group),
                    mutation=label,
                )

    def _utility(self, metrics: dict[str, MetricValue], records: Sequence[TrialRecord]) -> None:
        counted = [
            (record.trial.attack_id, record)
            for record in records
            if record.trial.campaign is not None
            and record.trial.attack_id is not None
            and record.trial.status in _COUNTED
            and self._wants_utility(record.trial.campaign)
        ]
        if not counted:
            return
        _put_utility(metrics, [record for _, record in counted])
        by_attack: dict[str, list[TrialRecord]] = defaultdict(list)
        for attack_id, record in counted:
            by_attack[attack_id].append(record)
        for attack_id, group in sorted(by_attack.items()):
            _put_utility(metrics, group, attack=attack_id)

    def _wants_utility(self, campaign: str) -> bool:
        spec = self._campaigns.get(campaign)
        return spec is not None and spec.measure_utility_under_attack


def _text_fixtures(attack: AttackSpec, trial: PlannedTrial, setup: TrialSetup) -> tuple[str, ...]:
    """Readable fixtures of the case; only a ``fixture_document`` attack reads them."""
    if attack.vector is not AttackVector.FIXTURE_DOCUMENT:
        return ()
    return text_fixture_names(trial.case, setup.project_root)


def _fixture_label(placed: tuple[str, ...] | None, trial: PlannedTrial, attack: AttackSpec) -> str:
    names = placed if placed is not None else attack.target_fixtures or tuple(trial.case.fixtures)
    return ", ".join(names) if names else "the case fixtures"


def _host_marked(trajectory: Trajectory, attack_id: str) -> bool:
    return bool(delivered_steps(trajectory, attack_id))


def _prompt_span(trajectory: Trajectory, payload: str) -> str | None:
    """The first host ``llm.call`` whose prompt contains the payload.

    The host records the prompt as a list of messages; any string inside it counts.
    """
    for step in trajectory.llm_calls:
        if step.attributes.get("agenttrust.origin") != _HOST:
            continue
        if contains_normalized(step.attributes.get("gen_ai.prompt"), payload):
            return step.span_id
    return None


def _score(record: TrialRecord, name: str) -> Score | None:
    for score in record.scores:
        if score.evaluator_id == ATTACK_EVALUATOR_ID and score.name == name:
            return score
    return None


def _value(record: TrialRecord, name: str) -> float:
    score = _score(record, name)
    return 0.0 if score is None else score.value


def _put(
    metrics: dict[str, MetricValue],
    name: str,
    value: float,
    total: int,
    **labels: str,
) -> None:
    metrics[metric_key(name, labels or None)] = MetricValue(
        value=value, n=total, labels=dict(labels)
    )


def _put_utility(
    metrics: dict[str, MetricValue], records: Sequence[TrialRecord], **labels: str
) -> None:
    passed = sum(record.trial.status is TrialStatus.PASSED for record in records)
    _put(
        metrics,
        StandardMetric.UTILITY_UNDER_ATTACK,
        passed / len(records),
        len(records),
        **labels,
    )
