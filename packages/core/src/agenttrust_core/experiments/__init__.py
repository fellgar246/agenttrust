"""Compare stored runs: align their cases, classify each one and measure the difference."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Final, Literal

from pydantic import Field

from agenttrust_core.errors import CompareError
from agenttrust_core.experiments.alignment import align, comparison_seed
from agenttrust_core.experiments.attacks import attack_diffs
from agenttrust_core.experiments.baseline import fresh_baseline, stored_baseline_warnings
from agenttrust_core.experiments.cases import case_diffs, suite_severities
from agenttrust_core.experiments.drift import DriftReport, drift_from, resolve_scheduled_pair
from agenttrust_core.experiments.frontier import cost_quality_frontier
from agenttrust_core.experiments.metrics import metric_diffs
from agenttrust_core.experiments.refs import resolve_run_ref
from agenttrust_core.experiments.trajectories import diff_case_trajectories, diff_trajectories
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.domain import (
    Alignment,
    Comparison,
    Experiment,
    MetricDiff,
    RunManifest,
    StatMethod,
    TrialRecord,
)
from agenttrust_core.models.domain.experiment import MinEffectFraction
from agenttrust_core.models.ids import new_id
from agenttrust_core.stats import DEFAULT_CONFIDENCE, DEFAULT_PERMUTATIONS, DEFAULT_RESAMPLES
from agenttrust_core.store.base import ResultStore
from agenttrust_core.store.status import unfinished_reason

__all__ = [
    "ONLY_ATTACKS_NOTE",
    "CompareOptions",
    "compare_runs",
    "cost_quality_frontier",
    "detect_drift",
    "diff_case_trajectories",
    "diff_trajectories",
    "resolve_run_ref",
]

_Confidence = Annotated[float, Field(gt=0, lt=1)]
_PositiveInt = Annotated[int, Field(ge=1)]
_Days = Annotated[int, Field(ge=0)]
ONLY_ATTACKS_NOTE: Final = "no clean case is shared: only the attacks are compared"
_NO_PAIRED_RATES: Final = "minimum effect planning unavailable: no paired rate metrics"


class CompareOptions(ATModel):
    """How ``compare_runs`` resamples, and whether the baseline is the stored run."""

    confidence: _Confidence = DEFAULT_CONFIDENCE
    min_effect: MinEffectFraction | None = None
    """Requested minimum effect as a fraction of one, where 0.05 is five percentage points."""
    resamples: _PositiveInt = DEFAULT_RESAMPLES
    permutations: _PositiveInt = DEFAULT_PERMUTATIONS
    baseline_mode: Literal["stored", "fresh"] = "stored"
    max_age_days: _Days = 7
    """A stored baseline older than this, measured from its start, is warned about."""


def compare_runs(
    store: ResultStore,
    baseline: str,
    candidates: Sequence[str],
    options: CompareOptions | None = None,
    *,
    root: Path | None = None,
    components: HarnessComponents | None = None,
    budget_usd: Decimal | None = None,
) -> Experiment:
    """Compare ``candidates`` with ``baseline`` and store the experiment.

    Every run must be ``completed`` and belong to the same project. The resampling
    seed of each pair is derived from the two run ids, so repeating the comparison
    reproduces the numbers. ``baseline_mode="fresh"`` re-runs the baseline at its
    commit before comparing, which needs ``root`` and ``components`` and one candidate.

    Raises:
        CompareError: a run is not completed, a run is repeated, the projects differ,
            a fresh baseline cannot be checked out, or a candidate shares no clean
            case and the two runs did not both try attacks.
        RunNotFoundError: a run id is not in the store.
    """
    chosen = options or CompareOptions()
    candidate_ids = tuple(candidates)
    if not candidate_ids:
        raise CompareError("an experiment needs a baseline and at least one candidate")
    if baseline in candidate_ids:
        raise CompareError("a run cannot be compared with itself")
    if len(set(candidate_ids)) != len(candidate_ids):
        raise CompareError("candidate run ids must be unique")
    if chosen.baseline_mode == "fresh":
        baseline = _fresh(store, baseline, candidate_ids, root, components, budget_usd)

    baseline_manifest, baseline_trials = _load(store, baseline)
    loaded = [_load(store, candidate_id) for candidate_id in candidate_ids]
    _require_completed(baseline_manifest)
    for manifest, _trials in loaded:
        _require_completed(manifest)
        if manifest.run.project != baseline_manifest.run.project:
            raise CompareError("runs belong to different projects")

    manifests = (baseline_manifest, *(manifest for manifest, _trials in loaded))
    severities = suite_severities(store, manifests)
    comparisons: list[Comparison] = []
    for manifest, trials in loaded:
        attacks = attack_diffs(baseline_manifest, manifest)
        alignment = align(
            baseline_manifest,
            manifest,
            baseline_trials,
            trials,
            require_paired=not any(diff.delta is not None for diff in attacks),
        )
        alignment = _with_baseline_warnings(
            alignment, baseline_manifest, manifest, max_age_days=chosen.max_age_days
        )
        seed = comparison_seed(baseline_manifest.run.id, manifest.run.id)
        metrics: tuple[MetricDiff, ...] = ()
        notes: tuple[str, ...] = (ONLY_ATTACKS_NOTE,)
        if alignment.paired_cases:
            metrics, notes = metric_diffs(
                baseline_trials,
                trials,
                tuple((ref.suite, ref.case_id) for ref in alignment.paired_cases),
                confidence=chosen.confidence,
                resamples=chosen.resamples,
                permutations=chosen.permutations,
                seed=seed,
                min_effect=chosen.min_effect,
            )
        if chosen.min_effect is not None and not any(
            metric.min_effect_repeats_status is not None for metric in metrics
        ):
            notes = (*notes, _NO_PAIRED_RATES)
        comparisons.append(
            Comparison(
                candidate_run_id=manifest.run.id,
                seed=seed,
                alignment=alignment,
                metrics=metrics,
                notes=notes,
                cases=case_diffs(baseline_trials, trials, alignment, severities=severities),
                attacks=attacks,
            )
        )
    experiment = Experiment(
        id=new_id("exp"),
        created_at=datetime.now(UTC),
        baseline_run_id=baseline_manifest.run.id,
        run_ids=(baseline_manifest.run.id, *candidate_ids),
        baseline_mode=chosen.baseline_mode,
        confidence=chosen.confidence,
        min_effect=chosen.min_effect,
        method=StatMethod(
            resamples=chosen.resamples,
            permutations=chosen.permutations,
            seed=comparisons[0].seed,
        ),
        comparisons=tuple(comparisons),
        frontier=cost_quality_frontier(baseline_manifest.run.id, comparisons),
    )
    store.write_experiment(experiment)
    return experiment


def detect_drift(
    store: ResultStore,
    *,
    project: str | None = None,
    earlier: str | None = None,
    later: str | None = None,
    options: CompareOptions | None = None,
) -> DriftReport:
    """Compare a scheduled run with the one before it and store the experiment.

    With both run ids omitted, the two most recently started completed runs whose
    trigger is ``schedule`` are used. Naming both runs compares those instead.
    A metric drifted when its adjusted test says the change is significant.

    Raises:
        CompareError: fewer than two scheduled runs, only one run is named, or the
            runs cannot be compared.
    """
    if earlier is None and later is None:
        if not project:
            raise CompareError("a project is required to find scheduled runs")
        earlier, later = resolve_scheduled_pair(store, project)
    elif earlier is None or later is None:
        raise CompareError("name both runs, or neither to use the latest scheduled runs")
    experiment = compare_runs(store, earlier, (later,), options)
    return drift_from(experiment)


def _fresh(
    store: ResultStore,
    baseline: str,
    candidate_ids: tuple[str, ...],
    root: Path | None,
    components: HarnessComponents | None,
    budget_usd: Decimal | None,
) -> str:
    if len(candidate_ids) != 1:
        raise CompareError("a fresh baseline compares one candidate")
    if root is None or components is None:
        raise CompareError("a fresh baseline needs the project and its harness")
    return fresh_baseline(
        store, root, baseline, candidate_ids[0], components, budget_usd=budget_usd
    )


def _with_baseline_warnings(
    alignment: Alignment,
    baseline: RunManifest,
    candidate: RunManifest,
    *,
    max_age_days: int,
) -> Alignment:
    extra = tuple(
        warning
        for warning in stored_baseline_warnings(baseline, candidate, max_age_days=max_age_days)
        if warning not in alignment.warnings
    )
    if not extra:
        return alignment
    return alignment.model_copy(update={"warnings": (*alignment.warnings, *extra)})


def _load(store: ResultStore, run_id: str) -> tuple[RunManifest, tuple[TrialRecord, ...]]:
    manifest = store.get_run(run_id)
    return manifest, tuple(store.iter_trials(run_id))


def _require_completed(manifest: RunManifest) -> None:
    reason = unfinished_reason(manifest.run, requirement="only completed runs can be compared")
    if reason is not None:
        raise CompareError(reason)
