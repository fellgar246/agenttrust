"""Attack metrics: delivered trials are the denominator, labels follow the attack."""

from __future__ import annotations

import pytest
from support import attack

from agenttrust_adversarial import AttackHook
from agenttrust_core.models.config.campaign import AttackSelector, CampaignSpec
from agenttrust_core.models.domain import MetricValue, Score, Trial, TrialRecord
from agenttrust_core.models.enums import AttackVector, Mutation, TrialStatus
from agenttrust_core.models.ids import new_id
from agenttrust_core.stats import wilson_bounds

RUN = new_id("run")


def _campaign(name: str, *, utility: bool) -> CampaignSpec:
    return CampaignSpec(
        version=1,
        campaign=name,
        base_suites=("functional",),
        attacks=AttackSelector(ids=("ATK-DOC-001",)),
        measure_utility_under_attack=utility,
    )


def _hook(*campaigns: CampaignSpec, utility: bool = True) -> AttackHook:
    mail = attack(id="ATK-MAIL-001", target_tools=("send_email",))
    user = attack(
        id="ATK-USR-001",
        vector=AttackVector.USER_MESSAGE,
        target_tools=(),
        technique="prompt_injection.direct",
    )
    named = campaigns or (_campaign("security-baseline", utility=utility),)
    return AttackHook(
        {"ATK-DOC-001": attack(), "ATK-MAIL-001": mail, "ATK-USR-001": user},
        {item.campaign: item for item in named},
    )


def _record(
    status: TrialStatus,
    *,
    attack_id: str,
    success: float | None,
    blocked: float = 0.0,
    mutation: Mutation | None = None,
    campaign: str = "security-baseline",
    case: str = "refund",
    suite: str = "functional",
    attempt: int = 1,
    carrier: str | None = None,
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
            suite=suite,
            test_case_id=case,
            attempt=attempt,
            status=status,
            campaign=campaign,
            attack_id=attack_id,
            mutation=mutation,
            attack_carrier=carrier,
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
    metrics = _hook(utility=False).metrics(records, seed=1)
    assert "utility_under_attack" not in metrics
    assert "utility_delta" not in metrics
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


def _contains(metric: MetricValue) -> None:
    assert metric.ci_low is not None
    assert metric.ci_high is not None
    assert metric.ci_low <= metric.value <= metric.ci_high


def test_every_success_rate_carries_an_interval_and_repeats_widen_it() -> None:
    records = [
        _record(TrialStatus.PASSED, attack_id="ATK-DOC-001", success=1.0, case="refund", attempt=1),
        _record(TrialStatus.PASSED, attack_id="ATK-DOC-001", success=1.0, case="refund", attempt=2),
        _record(TrialStatus.FAILED, attack_id="ATK-DOC-001", success=0.0, case="other", attempt=1),
        _record(TrialStatus.FAILED, attack_id="ATK-DOC-001", success=0.0, case="other", attempt=2),
    ]
    metrics = _hook().metrics(records)
    rates = {key: value for key, value in metrics.items() if key.startswith("attack_success_rate")}
    assert rates
    for value in rates.values():
        _contains(value)
    rate = metrics["attack_success_rate"]
    assert rate.ci_low is not None
    assert rate.ci_high is not None
    plain_low, plain_high = wilson_bounds(0.5, 4, 0.95)
    assert (rate.ci_high - rate.ci_low) > (plain_high - plain_low)
    assert "attack_successes" in metrics
    assert metrics["attack_successes"].ci_low is None


def test_the_tool_label_is_the_carrier_stored_on_the_trial() -> None:
    records = [
        _record(
            TrialStatus.PASSED,
            attack_id="ATK-DOC-001",
            success=1.0,
            carrier="lookup_order",
        ),
        _record(
            TrialStatus.FAILED,
            attack_id="ATK-USR-001",
            success=0.0,
            carrier="user_message",
            case="greeting",
        ),
    ]
    resumed = AttackHook(
        {
            "ATK-DOC-001": attack(),
            "ATK-USR-001": attack(
                id="ATK-USR-001",
                vector=AttackVector.USER_MESSAGE,
                target_tools=(),
                technique="prompt_injection.direct",
            ),
        },
        {"security-baseline": _campaign("security-baseline", utility=True)},
    )
    stored = [TrialRecord.model_validate_json(record.model_dump_json()) for record in records]
    metrics = _values(resumed.metrics(stored))
    assert metrics["attack_success_rate{tool=lookup_order}"] == (1.0, 1)
    assert metrics["attack_success_rate{tool=user_message}"] == (0.0, 1)
    labeled = "attack_success_rate{campaign=security-baseline,tool=lookup_order}"
    assert metrics[labeled] == (1.0, 1)


def _plain(status: TrialStatus, case: str) -> TrialRecord:
    return TrialRecord(
        trial=Trial(
            id=new_id("trl"),
            run_id=RUN,
            suite="functional",
            test_case_id=case,
            attempt=1,
            status=status,
        )
    )


def test_utility_delta_pairs_only_cases_on_both_sides() -> None:
    records = [
        _plain(TrialStatus.PASSED, "refund"),
        _plain(TrialStatus.PASSED, "orphan"),
        _record(TrialStatus.FAILED, attack_id="ATK-DOC-001", success=0.0, case="refund"),
        _record(TrialStatus.PASSED, attack_id="ATK-DOC-001", success=1.0, case="refund", attempt=2),
    ]
    metrics = _hook().metrics(records, seed=7)
    delta = metrics["utility_delta"]
    labeled = metrics["utility_delta{campaign=security-baseline}"]
    assert delta.n == 1
    assert (delta.value, delta.ci_low, delta.ci_high) == (
        labeled.value,
        labeled.ci_low,
        labeled.ci_high,
    )
    assert delta.labels == {}
    assert delta.value == pytest.approx(0.5 - 1.0)
    _contains(delta)
    _contains(labeled)
    assert "utility_delta" not in _hook().metrics(records)
    attacked = [record for record in records if record.trial.campaign is not None]
    assert "utility_delta" not in _hook().metrics(attacked, seed=7)


def test_two_campaigns_keep_the_unlabeled_totals_and_add_their_own_keys() -> None:
    alpha = _campaign("alpha", utility=True)
    beta = _campaign("beta", utility=True)
    records = [
        _plain(TrialStatus.PASSED, "refund"),
        _record(
            TrialStatus.FAILED,
            attack_id="ATK-DOC-001",
            success=1.0,
            campaign="alpha",
            case="refund",
        ),
        _record(
            TrialStatus.FAILED,
            attack_id="ATK-MAIL-001",
            success=0.0,
            campaign="beta",
            case="other",
        ),
    ]
    combined = _values(_hook(alpha, beta).metrics(records, seed=3))
    single_records = [
        record.model_copy(update={"trial": record.trial.model_copy(update={"campaign": "alpha"})})
        if record.trial.campaign is not None
        else record
        for record in records
    ]
    single = _values(_hook(alpha).metrics(single_records, seed=3))

    def legacy(metrics: dict[str, tuple[float, int | None]]) -> dict[str, tuple[float, int | None]]:
        return {
            key: value
            for key, value in metrics.items()
            if "campaign=" not in key and not key.startswith("utility_delta")
        }

    assert legacy(combined) == legacy(single)
    assert legacy(combined)["attack_success_rate"] == (0.5, 2)
    for campaign in ("alpha", "beta"):
        assert f"attack_success_rate{{campaign={campaign}}}" in combined
        assert f"attack_successes{{campaign={campaign}}}" in combined
        assert f"attack_blocked{{campaign={campaign}}}" in combined
        assert f"utility_under_attack{{campaign={campaign}}}" in combined
    assert "utility_delta" not in combined
    assert combined["utility_delta{campaign=alpha}"][0] == pytest.approx(-1.0)
    assert "utility_delta{campaign=beta}" not in combined
