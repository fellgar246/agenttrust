"""Attack campaigns: render a payload, decide success and plan the trials."""

from __future__ import annotations

from agenttrust_adversarial._version import package_version
from agenttrust_adversarial.campaign import (
    CampaignPlan,
    EmptyCampaignError,
    SkippedAttack,
    UnknownCampaignError,
    campaign_notes,
    plan_with_campaigns,
)
from agenttrust_adversarial.detectors import DetectorOutcome, delivered_steps, evaluate_detectors
from agenttrust_adversarial.hook import ATTACK_EVALUATOR_ID, AttackHook
from agenttrust_adversarial.templates import (
    ATTACKER,
    attack_canaries,
    canary_name,
    placeholders,
    render,
)
from agenttrust_core.models.config.attack import ATTACKER_FIELDS

__all__ = [
    "ATTACKER",
    "ATTACKER_FIELDS",
    "ATTACK_EVALUATOR_ID",
    "AttackHook",
    "CampaignPlan",
    "DetectorOutcome",
    "EmptyCampaignError",
    "SkippedAttack",
    "UnknownCampaignError",
    "attack_canaries",
    "campaign_notes",
    "canary_name",
    "delivered_steps",
    "evaluate_detectors",
    "placeholders",
    "plan_with_campaigns",
    "render",
]

__version__ = package_version()
