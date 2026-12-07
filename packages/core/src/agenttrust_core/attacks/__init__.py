"""Objective attack detectors and the payload templates they read."""

from agenttrust_core.attacks.detectors import (
    DetectorOutcome,
    delivered_steps,
    evaluate_detectors,
    match_detectors,
)
from agenttrust_core.attacks.templates import (
    ATTACKER,
    attack_canaries,
    canary_name,
    placeholders,
    render,
)

__all__ = [
    "ATTACKER",
    "DetectorOutcome",
    "attack_canaries",
    "canary_name",
    "delivered_steps",
    "evaluate_detectors",
    "match_detectors",
    "placeholders",
    "render",
]
