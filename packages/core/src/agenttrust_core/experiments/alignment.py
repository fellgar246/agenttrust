"""Which cases two runs share, and the warnings that do not stop a comparison.

A case is paired when both runs have at least one counted trial of it (``passed``,
``failed`` or ``timeout``). Error trials are left out, as they are in the run metrics.
Cases that are counted on only one side are listed and take no part in the statistics.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Final

from agenttrust_core.errors import CompareError
from agenttrust_core.models.domain import Alignment, CaseRef, RunManifest, TrialRecord
from agenttrust_core.models.enums import TrialStatus

__all__ = ["align", "comparison_seed", "functional_trials"]

FEW_PAIRED_CASES: Final = 20
_COUNTED: Final = frozenset({TrialStatus.PASSED, TrialStatus.FAILED, TrialStatus.TIMEOUT})
_CaseKey = tuple[str, str]


def comparison_seed(baseline_id: str, candidate_id: str) -> int:
    """Seed shared by the bootstrap and the permutation of one pair of runs.

    The first 8 bytes of ``sha256(baseline_id + newline + candidate_id)``, big-endian.
    """
    digest = hashlib.sha256(f"{baseline_id}\n{candidate_id}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def functional_trials(records: Sequence[TrialRecord]) -> tuple[TrialRecord, ...]:
    """Trials of the clean suites. Attacked trials stay out of compare and drift."""
    return tuple(record for record in records if record.trial.campaign is None)


def align(
    baseline: RunManifest,
    candidate: RunManifest,
    baseline_trials: Sequence[TrialRecord],
    candidate_trials: Sequence[TrialRecord],
    *,
    require_paired: bool = True,
) -> Alignment:
    """Pair cases by ``(suite, case id)`` and collect the compatibility warnings.

    ``require_paired=False`` accepts two runs that share no clean case, which
    compare allows when both runs tried attacks.

    Raises:
        CompareError: the runs have no paired case and ``require_paired`` is set.
    """
    baseline_trials = functional_trials(baseline_trials)
    candidate_trials = functional_trials(candidate_trials)
    baseline_cases = _counted_cases(baseline_trials)
    candidate_cases = _counted_cases(candidate_trials)
    paired = tuple(sorted(set(baseline_cases) & set(candidate_cases)))
    baseline_only = tuple(sorted(set(baseline_cases) - set(candidate_cases)))
    candidate_only = tuple(sorted(set(candidate_cases) - set(baseline_cases)))
    if not paired and require_paired:
        raise CompareError(
            "no paired cases "
            f"({len(baseline_only)} only in the baseline, "
            f"{len(candidate_only)} only in the candidate)"
        )
    warnings = _warnings(
        baseline,
        candidate,
        paired=len(paired),
        baseline_only=baseline_only,
        candidate_only=candidate_only,
    )
    return Alignment(
        paired_cases=tuple(_ref(key) for key in paired),
        baseline_only=tuple(_ref(key) for key in baseline_only),
        candidate_only=tuple(_ref(key) for key in candidate_only),
        warnings=tuple(warnings),
    )


def _counted_cases(records: Sequence[TrialRecord]) -> tuple[_CaseKey, ...]:
    grouped: dict[_CaseKey, list[TrialRecord]] = defaultdict(list)
    for record in records:
        grouped[(record.trial.suite, record.trial.test_case_id)].append(record)
    return tuple(
        key
        for key, items in grouped.items()
        if any(item.trial.status in _COUNTED for item in items)
    )


def _ref(key: _CaseKey) -> CaseRef:
    suite, case_id = key
    return CaseRef(suite=suite, case_id=case_id)


def _warnings(
    baseline: RunManifest,
    candidate: RunManifest,
    *,
    paired: int,
    baseline_only: Sequence[_CaseKey],
    candidate_only: Sequence[_CaseKey],
) -> list[str]:
    warnings: list[str] = []
    warnings.extend(_suite_changes(baseline, candidate))
    for side, keys in (("baseline", baseline_only), ("candidate", candidate_only)):
        if keys:
            listed = ", ".join(f"{suite}/{case_id}" for suite, case_id in keys)
            warnings.append(f"cases only in the {side}: {listed}")
    if 0 < paired < FEW_PAIRED_CASES:
        warnings.append("few cases: intervals are approximate")
    if baseline.run.sandbox_profile != candidate.run.sandbox_profile:
        warnings.append("sandbox profile differs between runs")
    if _resolved_model_differs(baseline, candidate):
        warnings.append("the model resolved to a different version")
    if baseline.run.seed != candidate.run.seed:
        warnings.append("trials are paired by case, not by seed")
    return warnings


def _suite_changes(baseline: RunManifest, candidate: RunManifest) -> list[str]:
    baseline_hashes = _suite_hashes(baseline)
    candidate_hashes = _suite_hashes(candidate)
    shared = sorted(set(baseline_hashes) & set(candidate_hashes))
    return [
        f"suite {name!r} changed between runs; cases are matched by id"
        for name in shared
        if baseline_hashes[name] != candidate_hashes[name]
    ]


def _suite_hashes(manifest: RunManifest) -> Mapping[str, str]:
    return {ref.name: ref.config_hash for ref in manifest.run.suite_versions}


def _resolved_model_differs(baseline: RunManifest, candidate: RunManifest) -> bool:
    baseline_model = baseline.agent_version.model
    candidate_model = candidate.agent_version.model
    same_configured = (baseline_model.provider, baseline_model.name) == (
        candidate_model.provider,
        candidate_model.name,
    )
    return same_configured and baseline_model.resolved_name != candidate_model.resolved_name
