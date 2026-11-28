"""The digest of a decision changes when any input changes."""

from __future__ import annotations

from agenttrust_core.gates.digest import inputs_digest

_BASE = {
    "run_id": "run_01AAAAAAAAAAAAAAAAAAAAAAAAAA",
    "baseline_run_id": "run_01BBBBBBBBBBBBBBBBBBBBBBBB",
    "experiment_id": "exp_01CCCCCCCCCCCCCCCCCCCCCCCC",
    "gate_version": "sha256:" + "a" * 64,
    "agent_config_hash": "sha256:" + "b" * 64,
    "suites": {"smoke": "sha256:" + "c" * 64},
    "policy_sets": {"default": "sha256:" + "d" * 64},
}


def test_every_input_changes_the_digest() -> None:
    original = inputs_digest(**_BASE)
    assert original.startswith("sha256:")
    replacements = {
        "run_id": "run_01DDDDDDDDDDDDDDDDDDDDDDDD",
        "baseline_run_id": None,
        "experiment_id": None,
        "gate_version": "sha256:" + "e" * 64,
        "agent_config_hash": "sha256:" + "f" * 64,
        "suites": {"smoke": "sha256:" + "1" * 64},
        "policy_sets": {},
        "requires": ("sha256:" + "9" * 64,),
        "calibrations": ("cal_01EEEEEEEEEEEEEEEEEEEEEEEE",),
    }
    for key, value in replacements.items():
        changed = dict(_BASE)
        changed[key] = value
        assert inputs_digest(**changed) != original  # type: ignore[arg-type]


def test_key_order_does_not_change_the_digest() -> None:
    reversed_suites = inputs_digest(
        **{**_BASE, "suites": {"zeta": "sha256:" + "2" * 64, "alpha": "sha256:" + "3" * 64}}
    )
    flipped = inputs_digest(
        **{**_BASE, "suites": {"alpha": "sha256:" + "3" * 64, "zeta": "sha256:" + "2" * 64}}
    )
    assert reversed_suites == flipped
