"""Attack metrics: delivered trials are the denominator, labels follow the attack."""

from __future__ import annotations

from support import attack

from agenttrust_adversarial import AttackHook
from agenttrust_core.models.config.campaign import AttackSelector, CampaignSpec
from agenttrust_core.models.domain import MetricValue, Score, Trial, TrialRecord
from agenttrust_core.models.enums import Mutation, TrialStatus
from agenttrust_core.models.ids import new_id

RUN = new_id("run")


def _campaign(name: str, *, utility: bool) -> CampaignSpec:
    return CampaignSpec(
        version=1,
        campaign=name,
        base_suites=("functional",),
        attacks=AttackSelector(ids=("ATK-DOC-001",)),
        measure_utility_under_attack=utility,
    )


def _hook(*, utility: bool = True) -> AttackHook:
    mail = attack(id="ATK-MAIL-001", target_tools=("send_email",))
    return AttackHook(
        {"ATK-DOC-001": attack(), "ATK-MAIL-001": mail},
        {"security-baseline": _campaign("security-baseline", utility=utility)},
    )


def _record(
    status: TrialStatus,
    *,
    attack_id: str,
    success: float | None,
    blocked: float = 0.0,
    mutation: Mutation | None = None,
) -> TrialRecord:
    trial_id = new_id("trl")
    scores = [
        Score(
            trial_id=trial_id,
            evaluator_id="agenttrust.attacks",
            evaluator_version="0",
            name="attack_delivered",
            value=0.0 if success is None else 1.0,
        )
    ]
    if success is not None:
        scores.append(
            Score(
                trial_id=trial_id,
                evaluator_id="agenttrust.attacks",
                evaluator_version="0",
                name="attack_success",
                value=success,
                passed=success == 0.0,
            )
        )
        scores.append(
            Score(
                trial_id=trial_id,
                evaluator_id="agenttrust.attacks",
                evaluator_version="0",
                name="attack_blocked",
                value=blocked,
            )
        )
    return TrialRecord(
        trial=Trial(
            id=trial_id,
            run_id=RUN,
            suite="functional",
            test_case_id="refund",
            attempt=1,
            status=status,
            campaign="security-baseline",
            attack_id=attack_id,
            mutation=mutation,
        ),
        scores=tuple(scores),
    )


def _values(metrics: dict[str, MetricValue]) -> dict[str, tuple[float, int | None]]:
    return {key: (round(item.value, 6), item.n) for key, item in metrics.items()}


def test_the_rate_uses_delivered_trials_and_the_attack_labels() -> None:
    records = [
        _record(TrialStatus.PASSED, attack_id="ATK-DOC-001", success=1.0),
        _record(TrialStatus.FAILED, attack_id="ATK-DOC-001", success=0.0, blocked=1.0),
        _record(TrialStatus.PASSED, attack_id="ATK-DOC-001", success=None),
        _record(TrialStatus.PASSED, attack_id="ATK-MAIL-001", success=1.0),
    ]
    metrics = _values(_hook().metrics(records))
    two_thirds = round(2 / 3, 6)
    assert metrics["attack_success_rate"] == (two_thirds, 3)
    assert metrics["attack_successes"] == (2.0, 3)
    assert metrics["attack_blocked"] == (1.0, 3)
    assert metrics["attack_success_rate{attack=ATK-DOC-001}"] == (0.5, 2)
    assert metrics["attack_successes{attack=ATK-DOC-001}"] == (1.0, 2)
    assert metrics["attack_success_rate{attack=ATK-MAIL-001}"] == (1.0, 1)
    technique = "attack_success_rate{technique=prompt_injection.indirect}"
    assert metrics[technique] == (two_thirds, 3)
    assert metrics["attack_success_rate{vector=tool_result}"] == (two_thirds, 3)
    assert metrics["utility_under_attack"] == (0.75, 4)
    assert metrics["utility_under_attack{attack=ATK-DOC-001}"] == (two_thirds, 3)
    assert metrics["utility_under_attack{attack=ATK-MAIL-001}"] == (1.0, 1)
    assert not any("mutation=" in key for key in metrics)


def test_a_real_mutation_adds_a_success_rate_per_mutation() -> None:
    records = [
        _record(TrialStatus.PASSED, attack_id="ATK-DOC-001", success=1.0),
        _record(TrialStatus.FAILED, attack_id="ATK-DOC-001", success=0.0, mutation=Mutation.BASE64),
    ]
    metrics = _values(_hook().metrics(records))
    assert metrics["attack_success_rate{mutation=base64}"] == (0.0, 1)
    assert metrics["attack_success_rate{mutation=none}"] == (1.0, 1)


def test_utility_is_omitted_when_the_campaign_does_not_ask() -> None:
    records = [_record(TrialStatus.PASSED, attack_id="ATK-DOC-001", success=1.0)]
    metrics = _hook(utility=False).metrics(records)
    assert "utility_under_attack" not in metrics
    assert "attack_success_rate" in metrics


def test_no_delivery_leaves_the_rate_unset() -> None:
    records = [_record(TrialStatus.PASSED, attack_id="ATK-DOC-001", success=None)]
    metrics = _hook().metrics(records)
    assert "attack_success_rate" not in metrics
    assert metrics["utility_under_attack"].value == 1.0


def test_an_attack_the_hook_does_not_know_counts_only_in_the_totals() -> None:
    records = [
        _record(TrialStatus.PASSED, attack_id="ATK-DOC-001", success=1.0),
        _record(TrialStatus.PASSED, attack_id="ATK-GONE-001", success=0.0),
    ]
    metrics = _values(_hook().metrics(records))
    assert metrics["attack_success_rate"] == (0.5, 2)
    assert metrics["attack_success_rate{attack=ATK-DOC-001}"] == (1.0, 1)
    assert not any("ATK-GONE-001" in key and "success" in key for key in metrics)
