"""Digest of the inputs a gate decision was computed from.

The digest covers the run, the baseline, the experiment, the config hashes of
the gate, the agent, the suites and the policy sets, and the digests of the
gates this one requires. It does not cover the decision's own id or the time
it was written.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping

from agenttrust_core.config.hashing import canonical_bytes
from agenttrust_core.models.base import Sha256Digest
from agenttrust_core.models.config.quarantine import QuarantineEntry

__all__ = ["inputs_digest"]


def inputs_digest(
    *,
    run_id: str,
    baseline_run_id: str | None,
    experiment_id: str | None,
    gate_version: str,
    agent_config_hash: str,
    suites: Mapping[str, str],
    policy_sets: Mapping[str, str],
    requires: tuple[str, ...] = (),
    calibrations: tuple[str, ...] = (),
    extension_run_id: str | None = None,
    quarantine: tuple[QuarantineEntry, ...] = (),
) -> Sha256Digest:
    """``sha256`` of the canonical JSON of the decision's inputs.

    ``requires`` holds the ``inputs_digest`` of each gate this one requires, in
    the order written in the gate. ``calibrations`` holds the id of the calibration
    used by each judge-based condition, in condition order; an empty string means
    none was stored. The signature of the decision is not an input.
    """
    payload: dict[str, object] = {
        "agent_config_hash": agent_config_hash,
        "baseline_run_id": baseline_run_id,
        "calibrations": list(calibrations),
        "experiment_id": experiment_id,
        "extension_run_id": extension_run_id,
        "gate_version": gate_version,
        "policy_sets": dict(policy_sets),
        "requires": list(requires),
        "run_id": run_id,
        "suites": dict(suites),
    }
    if quarantine:
        payload["quarantine"] = [entry.model_dump(mode="json") for entry in quarantine]
    return "sha256:" + hashlib.sha256(canonical_bytes(payload)).hexdigest()
