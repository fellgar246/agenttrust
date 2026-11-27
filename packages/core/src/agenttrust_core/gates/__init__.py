"""Decide whether a stored run may pass a gate.

``check_gate`` reads a completed run and the gate file. It does not execute the
candidate. A fresh baseline has to be executed first; its run id is passed in.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from pydantic import Field

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import GateCheckError, GateNotFoundError
from agenttrust_core.experiments.cases import suite_severities
from agenttrust_core.gates.digest import inputs_digest
from agenttrust_core.gates.relative import BaselineView, evaluate_relative, prepare_baseline
from agenttrust_core.gates.rules import (
    POINT_MODE_WARNING,
    aggregate_result,
    evaluate_absolute,
    is_blocked,
)
from agenttrust_core.gates.summary import render_gate_junit, render_summary, render_text
from agenttrust_core.gates.values import observe
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.config.gate import BaselineCondition, GateCondition, GateFile
from agenttrust_core.models.domain import ConditionResult, GateDecision, RunManifest, TrialRecord
from agenttrust_core.models.enums import RunStatus, Severity
from agenttrust_core.models.ids import new_id
from agenttrust_core.store.base import ResultStore

__all__ = [
    "GateOptions",
    "check_gate",
    "render_gate_junit",
    "render_summary",
    "render_text",
]

_PositiveInt = Annotated[int, Field(ge=1)]
_CaseKey = tuple[str, str]


class GateOptions(ATModel):
    """How a check names its baseline and how finely a comparison is resampled."""

    baseline: str | None = None
    """Replaces the baseline reference written in the gate."""
    resamples: _PositiveInt = 2000
    permutations: _PositiveInt = 10_000
    """Permutations of a baseline comparison. Absolute conditions do not use them."""


def check_gate(
    store: ResultStore,
    project: LoadedProject,
    gate_name: str,
    run_id: str,
    options: GateOptions | None = None,
    *,
    baseline_run_id: str | None = None,
) -> GateDecision:
    """Decide ``gate_name`` for a completed run.

    The same run and gate decide the same way. A second check reuses the stored
    experiment, so the decision matches aside from its id and ``created_at``.

    Raises:
        GateNotFoundError: the project has no gate with this name.
        GateCheckError: the run is not completed, it belongs to another project, or
            the baseline cannot be compared.
        RunNotFoundError: ``run_id`` or the baseline id is not in the store.
    """
    chosen = options or GateOptions()
    gate = _gate(project, gate_name)
    manifest = _run(store, project, run_id)
    records = tuple(store.iter_trials(run_id))
    severities = suite_severities(store, (manifest,))
    view: BaselineView | None = None
    if any(isinstance(condition, BaselineCondition) for condition in gate.conditions):
        view = prepare_baseline(
            store,
            gate,
            manifest,
            records,
            baseline_ref=chosen.baseline,
            baseline_run_id=baseline_run_id,
            resamples=chosen.resamples,
            permutations=chosen.permutations,
        )
    warnings: list[str] = []
    if gate.decision_mode == "point":
        warnings.append(POINT_MODE_WARNING)
    if view is not None:
        warnings.extend(view.warnings)
    results = tuple(
        _condition(condition, run_id, records, severities, view, gate, chosen)
        for condition in gate.conditions
    )
    result = aggregate_result(results, warnings)
    version = _gate_version(project, gate_name, gate)
    baseline_id = None if view is None else view.baseline.run.id
    experiment_id = None if view is None else view.experiment.id
    return GateDecision(
        id=new_id("gdc"),
        gate_id=gate.gate,
        gate_version=version,
        run_id=manifest.run.id,
        baseline_run_id=baseline_id,
        experiment_id=experiment_id,
        result=result,
        blocked=is_blocked(result, gate),
        decision_mode=gate.decision_mode,
        confidence=gate.confidence,
        conditions=results,
        warnings=tuple(warnings),
        inputs_digest=inputs_digest(
            run_id=manifest.run.id,
            baseline_run_id=baseline_id,
            experiment_id=experiment_id,
            gate_version=version,
            agent_config_hash=manifest.agent_version.config_hash,
            suites={suite.name: suite.config_hash for suite in manifest.suites},
            policy_sets=dict(manifest.run.policy_set_versions),
        ),
        created_at=datetime.now(UTC),
    )


def _condition(
    condition: GateCondition,
    run_id: str,
    records: tuple[TrialRecord, ...],
    severities: dict[_CaseKey, Severity],
    view: BaselineView | None,
    gate: GateFile,
    options: GateOptions,
) -> ConditionResult:
    if isinstance(condition, BaselineCondition):
        if view is None:
            raise GateCheckError(f"condition '{condition.id}' has no baseline comparison")
        return evaluate_relative(
            condition,
            view,
            decision_mode=gate.decision_mode,
            resamples=options.resamples,
            permutations=options.permutations,
        )
    observed = observe(records, condition, severities)
    return evaluate_absolute(
        condition,
        run_id=run_id,
        observed=None if observed is None else observed.value,
        n=None if observed is None else observed.n,
        cases=None if observed is None else observed.cases,
        hits=() if observed is None else observed.hits,
    )


def _gate(project: LoadedProject, name: str) -> GateFile:
    loaded = project.gates.get(name)
    if loaded is None:
        raise GateNotFoundError(name, known=tuple(project.gates))
    if loaded.model.gate != name:
        raise GateCheckError(
            f"gate file '{loaded.path}' is named '{loaded.model.gate}', not '{name}'"
        )
    return loaded.model


def _run(store: ResultStore, project: LoadedProject, run_id: str) -> RunManifest:
    manifest = store.get_run(run_id)
    if manifest.run.status is not RunStatus.COMPLETED:
        status = manifest.run.status.value
        raise GateCheckError(f"run {run_id} is {status}; only a completed run can be checked")
    project_name = project.manifest.project
    if manifest.run.project != project_name:
        raise GateCheckError(
            f"run {run_id} belongs to project '{manifest.run.project}', not '{project_name}'"
        )
    return manifest


def _gate_version(project: LoadedProject, name: str, gate: GateFile) -> str:
    hashes = project.hashes
    if hashes is not None and name in hashes.gates:
        return hashes.gates[name]
    return config_hash(HashKind.GATE, gate)
