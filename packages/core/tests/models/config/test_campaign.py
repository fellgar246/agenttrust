"""CampaignSpec and attack selection."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from agenttrust_core.models.config import CampaignSpec

MINIMAL: dict[str, Any] = {
    "version": 1,
    "campaign": "smoke",
    "base_suites": ["functional"],
    "attacks": {"ids": ["ATK-DIRECT-001"]},
}


def test_reference_campaign_validates(campaign_data: dict[str, Any]) -> None:
    campaign = CampaignSpec.model_validate(campaign_data)
    assert campaign.campaign == "security-baseline"
    assert campaign.base_suites == ("functional",)
    assert "exfiltration" in campaign.attacks.include_tags
    assert campaign.repeat == 3
    assert campaign.seed == 42
    assert campaign.measure_utility_under_attack is True


def test_campaign_roundtrips(campaign_data: dict[str, Any]) -> None:
    campaign = CampaignSpec.model_validate(campaign_data)
    assert CampaignSpec.model_validate_json(campaign.model_dump_json()) == campaign


def test_builtin_without_tags_or_ids_is_valid() -> None:
    campaign = CampaignSpec.model_validate({**MINIMAL, "attacks": {"builtin": True}})
    assert campaign.attacks.builtin is True
    assert campaign.attacks.include_tags == ()
    assert campaign.attacks.ids == ()


def test_campaign_defaults() -> None:
    campaign = CampaignSpec.model_validate(MINIMAL)
    assert campaign.repeat is None
    assert campaign.seed is None
    assert campaign.measure_utility_under_attack is False
    assert campaign.attacks.include_tags == ()
    assert campaign.attacks.exclude_tags == ()


@pytest.mark.parametrize(
    "attacks",
    [{}, {"exclude_tags": ["slow"]}, {"include_tags": [], "ids": []}],
)
def test_campaign_needs_an_attack_selector(attacks: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="'include_tags' or 'ids'"):
        CampaignSpec.model_validate({**MINIMAL, "attacks": attacks})


def test_campaign_without_attacks_block_rejected() -> None:
    data = {key: value for key, value in MINIMAL.items() if key != "attacks"}
    with pytest.raises(ValidationError):
        CampaignSpec.model_validate(data)


def test_attack_ids_must_be_well_formed() -> None:
    with pytest.raises(ValidationError):
        CampaignSpec.model_validate({**MINIMAL, "attacks": {"ids": ["atk-direct-001"]}})


def test_campaign_needs_a_base_suite() -> None:
    with pytest.raises(ValidationError):
        CampaignSpec.model_validate({**MINIMAL, "base_suites": []})


def test_base_suites_are_unique() -> None:
    with pytest.raises(ValidationError, match="more than once"):
        CampaignSpec.model_validate({**MINIMAL, "base_suites": ["functional", "functional"]})


def test_repeat_must_be_positive() -> None:
    with pytest.raises(ValidationError):
        CampaignSpec.model_validate({**MINIMAL, "repeat": 0})
