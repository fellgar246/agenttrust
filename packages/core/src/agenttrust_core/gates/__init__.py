"""Decide whether a stored run may pass a gate.

``check_gate`` reads a completed run and the gate file. It does not execute the
candidate. A fresh baseline has to be executed first; its run id is passed in.
"""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal
from typing import Annotated

from pydantic import Field

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import GateCheckError, GateNotFoundError
from agenttrust_core.experiments.cases import suite_severities
from agenttrust_core.gates.adaptive import (
    CAMPAIGN_NOT_RERUN,
    SKIPPED_RERUN,
    NotedCondition,
    RerunReport,
    extension_ids,
    load_rerun_note,
    not_rerunnable_reason,
    rerunnable,
    sequence_result,
)
from agenttrust_core.gates.calibration import (
    apply_judge_calibration,
    default_judge_name,
    observe_records,
)
from agenttrust_core.gates.digest import inputs_digest
from agenttrust_core.gates.findings import platform_finding_counts, security_finding_counts
from agenttrust_core.gates.interval import condition_interval, interval_seed, suggested_note
from agenttrust_core.gates.relative import (
    BaselineView,
    evaluate_relative,
    prepare_baseline,
    relative_exclusions,
)
from agenttrust_core.gates.rules import (
    POINT_MODE_WARNING,
    aggregate_result,
    evaluate_absolute,
    is_blocked,
)
from agenttrust_core.gates.selection import QUARANTINE_NO_CASES, quarantine_keys, select_trials
from agenttrust_core.gates.summary import render_gate_junit, render_summary, render_text
from agenttrust_core.gates.values import observe
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.config.gate import (
    BaselineCondition,
    GateCondition,
    GateFile,
    JudgeCalibration,
    ThresholdCondition,
)
from agenttrust_core.models.domain import (
    CalibrationUse,
    CaseRef,
    ConditionResult,
    GateDecision,
    JudgeCalibrationRecord,
    RunManifest,
    TrialRecord,
)
from agenttrust_core.models.enums import ConditionOutcome, GateResult, Severity
from agenttrust_core.models.ids import new_id
from agenttrust_core.store.base import ResultStore
from agenttrust_core.store.status import unfinished_reason

__all__ = [
    "GateOptions",
    "candidate_run",
    "chain_names",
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
    skip_rerun: bool = False
    """The caller asked not to add trials. A rerun already stored is still used."""
    rerun: RerunReport | None = None
    """What this check's rerun did. ``None`` reads the note stored with the extension."""


def chain_names(project: LoadedProject, gate_name: str) -> tuple[str, ...]:
    """Gates a check decides, requirements first, ending with ``gate_name``.

    A gate is listed once. A cycle raises ``GateCheckError`` before any decision.

    Raises:
        GateNotFoundError: ``gate_name`` or a gate it requires is not in the project.
        GateCheckError: the requirements form a cycle.
    """
    order: list[str] = []
    visiting: list[str] = []

    def walk(name: str) -> None:
        if name in order:
            return
        if name in visiting:
            cycle = [*visiting[visiting.index(name) :], name]
            raise GateCheckError("gate requirements cycle: " + " -> ".join(cycle))
        gate = _gate(project, name)
        visiting.append(name)
        for required in gate.requires:
            walk(required)
        visiting.pop()
        order.append(name)

    walk(gate_name)
    return tuple(order)


def check_gate(
    store: ResultStore,
    project: LoadedProject,
    gate_name: str,
    run_id: str,
    options: GateOptions | None = None,
    *,
    baseline_run_id: str | None = None,
    required: tuple[GateDecision, ...] | None = None,
    _stack: tuple[str, ...] = (),
) -> GateDecision:
    """Decide ``gate_name`` for a completed run.

    The same run and gate decide the same way. A second check reuses the stored
    experiment, so the decision matches aside from its id and ``created_at``.
    ``signature`` stays empty.

    Requirements are decided first. Pass ``required`` when the caller already
    decided them, in the order written on the gate. A required gate that blocks
    fails this one and blocks it, whichever ``on_fail`` says.

    Raises:
        GateNotFoundError: the project has no gate with this name, or a requirement
            names one that is missing.
        GateCheckError: the run is not completed, it belongs to another project, the
            baseline cannot be compared, or the requirements cycle.
        RunNotFoundError: ``run_id`` or the baseline id is not in the store.
    """
    if gate_name in _stack:
        cycle = (*_stack, gate_name)
        raise GateCheckError("gate requirements cycle: " + " -> ".join(cycle))
    chosen = options or GateOptions()
    gate = _gate(project, gate_name)
    if required is None:
        child_options = chosen.model_copy(update={"baseline": None})
        required = tuple(
            check_gate(store, project, name, run_id, child_options, _stack=(*_stack, gate_name))
            for name in gate.requires
        )
    elif tuple(item.gate_id for item in required) != gate.requires:
        raise GateCheckError(
            f"gate '{gate_name}' requires {', '.join(gate.requires) or 'nothing'}, "
            f"got {', '.join(item.gate_id for item in required) or 'nothing'}"
        )
    manifest = candidate_run(store, project, run_id)
    extensions = extension_ids(store, run_id)
    records = tuple(store.iter_trials(run_id))
    for extension_id in extensions:
        records = records + tuple(store.iter_trials(extension_id))
    rerun = chosen.rerun
    if rerun is None and extensions:
        rerun = load_rerun_note(store, extensions[-1])
    rerun = rerun or RerunReport()
    # A stored note from an older release can still contain the recorded cost.
    selection = manifest.run.selection
    replay = selection is not None and selection.model_mode == "replay"
    severities = suite_severities(store, (manifest,))
    quarantine = quarantine_keys(manifest.run.quarantine, severities)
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
    version = _gate_version(project, gate_name, gate)
    stored_calibrations = observe_records(project, tuple(store.list_judge_calibrations(limit=1000)))
    judge_name = default_judge_name(project.manifest.judges)
    policy = gate.judge_calibration or JudgeCalibration()
    judged = [
        _condition(
            condition,
            manifest.run.id,
            records,
            severities,
            view,
            gate,
            chosen,
            judge=judge_name,
            policy=policy,
            calibrations=stored_calibrations,
            gate_version=version,
            quarantine=quarantine,
        )
        for condition in gate.conditions
    ]
    results = tuple(item[0] for item in judged)
    exclusions = sorted({key for _, _, excluded in judged for key in excluded})
    if exclusions:
        cases = ", ".join(f"{suite}/{case}" for suite, case in exclusions)
        warnings.append(f"quarantine excluded {len(exclusions)} case(s): {cases}")
    results = _with_reruns(
        results,
        gate,
        tuple(gate.conditions),
        records,
        severities,
        rerun,
        warnings,
        skip_rerun=chosen.skip_rerun,
        quarantine=quarantine,
    )
    uses = tuple(item[1] for item in judged if item[1] is not None)
    blocked_requirements = _requirement_conditions(required)
    results = results + blocked_requirements
    result = aggregate_result(results, warnings)
    if manifest.run.stop_reason is not None:
        ran = manifest.run.counts.total
        planned = ran if manifest.run.planned_trials is None else manifest.run.planned_trials
        warnings.append(
            f"the run stopped ({manifest.run.stop_reason.value}) "
            f"after {ran} of {planned} planned trials"
        )
        if result is GateResult.PASS:
            result = GateResult.INCONCLUSIVE
    baseline_id = None if view is None else view.baseline.run.id
    experiment_id = None if view is None else view.experiment.id
    blocks = is_blocked(result, gate) or any(item.blocked for item in required)
    return GateDecision(
        id=new_id("gdc"),
        gate_id=gate.gate,
        gate_version=version,
        run_id=manifest.run.id,
        baseline_run_id=baseline_id,
        experiment_id=experiment_id,
        result=result,
        blocked=blocks,
        decision_mode=gate.decision_mode,
        confidence=gate.confidence,
        conditions=results,
        calibrations=uses,
        findings=security_finding_counts(records),
        platform_findings=platform_finding_counts(records),
        warnings=tuple(warnings),
        quarantine_exclusions=tuple(
            CaseRef(suite=suite, case_id=case) for suite, case in exclusions
        ),
        extension_run_id=rerun.extension_run_id,
        extra_trials=rerun.extra_trials,
        extra_cost_usd=Decimal(0) if replay else rerun.extra_cost_usd,
        inputs_digest=inputs_digest(
            run_id=manifest.run.id,
            baseline_run_id=baseline_id,
            experiment_id=experiment_id,
            gate_version=version,
            agent_config_hash=manifest.agent_version.config_hash,
            suites={suite.name: suite.config_hash for suite in manifest.suites},
            policy_sets=dict(manifest.run.policy_set_versions),
            requires=tuple(item.inputs_digest for item in required),
            calibrations=tuple(item.calibration_id or "" for item in uses),
            extension_run_id=rerun.extension_run_id,
            quarantine=manifest.run.quarantine,
        ),
        signature=None,
        created_at=datetime.now(UTC),
    )


def _with_reruns(
    results: tuple[ConditionResult, ...],
    gate: GateFile,
    conditions: tuple[GateCondition, ...],
    records: tuple[TrialRecord, ...],
    severities: dict[_CaseKey, Severity],
    rerun: RerunReport,
    warnings: list[str],
    *,
    skip_rerun: bool,
    quarantine: frozenset[_CaseKey] = frozenset(),
) -> tuple[ConditionResult, ...]:
    """Use the Robbins interval for conditions a rerun took on, and say why others did not."""
    noted = {item.condition_id: item for item in rerun.conditions if item.gate_name == gate.gate}
    asks = gate.on_inconclusive.action == "rerun"
    pairs = tuple(zip(results, conditions, strict=True))
    if skip_rerun and asks:
        pending = any(
            result.outcome is ConditionOutcome.INCONCLUSIVE
            and condition.id not in noted
            and rerunnable(condition, gate)
            for result, condition in pairs
        )
        if pending:
            warnings.append(SKIPPED_RERUN)
    updated: list[ConditionResult] = []
    for result, condition in pairs:
        info = noted.get(condition.id)
        if info is not None and info.stop == "not_rerunnable":
            warnings.append(CAMPAIGN_NOT_RERUN)
            updated.append(result.model_copy(update={"rerun_stop": "not_rerunnable"}))
        elif info is not None and info.stop == "quarantine_conflict":
            note = "a complete rerun would include quarantined cases"
            warnings.append(f"{condition.id}: {note}")
            reason = ". ".join(filter(None, (result.reason, note)))
            updated.append(result.model_copy(update={"rerun_stop": info.stop, "reason": reason}))
        elif info is not None and rerunnable(condition, gate):
            updated.append(
                _sequence(result, condition, records, severities, gate, info, quarantine)
            )
        elif (
            asks
            and not skip_rerun
            and result.outcome is ConditionOutcome.INCONCLUSIVE
            and not rerunnable(condition, gate)
        ):
            warnings.append(not_rerunnable_reason(condition, gate))
            updated.append(result.model_copy(update={"rerun_stop": "not_rerunnable"}))
        else:
            updated.append(result)
    return tuple(updated)


def _sequence(
    result: ConditionResult,
    condition: ThresholdCondition,
    records: tuple[TrialRecord, ...],
    severities: dict[_CaseKey, Severity],
    gate: GateFile,
    info: NotedCondition,
    quarantine: frozenset[_CaseKey] = frozenset(),
) -> ConditionResult:
    selection = select_trials(records, condition, severities=severities, quarantine=quarantine)
    observed = observe(records, condition, severities, selection=selection)
    return sequence_result(
        result,
        () if observed is None else observed.rows,
        op=condition.op,
        threshold=float(condition.value),
        confidence=gate.confidence,
        noted=info,
    )


def _requirement_conditions(required: tuple[GateDecision, ...]) -> tuple[ConditionResult, ...]:
    return tuple(
        ConditionResult(
            id=f"requires-{item.gate_id}",
            expected="not blocked",
            outcome=ConditionOutcome.FAIL,
            reason=f"required gate {item.gate_id} blocked",
            evidence_refs=(f"gate:{item.gate_id}",),
        )
        for item in required
        if item.blocked
    )


def _condition(
    condition: GateCondition,
    run_id: str,
    records: tuple[TrialRecord, ...],
    severities: dict[_CaseKey, Severity],
    view: BaselineView | None,
    gate: GateFile,
    options: GateOptions,
    *,
    judge: str | None,
    policy: JudgeCalibration,
    calibrations: tuple[JudgeCalibrationRecord, ...],
    gate_version: str,
    quarantine: frozenset[_CaseKey] = frozenset(),
) -> tuple[ConditionResult, CalibrationUse | None, tuple[_CaseKey, ...]]:
    if isinstance(condition, BaselineCondition):
        if view is None:
            raise GateCheckError(f"condition '{condition.id}' has no baseline comparison")
        excluded = relative_exclusions(condition, view)
        result = evaluate_relative(
            condition,
            view,
            decision_mode=gate.decision_mode,
            resamples=options.resamples,
            permutations=options.permutations,
            excluded=excluded,
        )
    else:
        selection = select_trials(records, condition, severities=severities, quarantine=quarantine)
        excluded = selection.excluded
        observed = observe(records, condition, severities, selection=selection)
        interval = None
        note = None
        value = n = cases = None
        hits: tuple[str, ...] = ()
        spans: tuple[tuple[str, ...], ...] = ()
        skip_reason = None if observed is None else observed.skip_reason
        if excluded and not selection.records:
            skip_reason = QUARANTINE_NO_CASES
        if observed is not None and skip_reason is None:
            value = observed.value
            n = observed.n
            cases = observed.cases
            hits = observed.hits
            spans = observed.spans
            if gate.decision_mode == "interval":
                interval, note = condition_interval(
                    observed,
                    condition,
                    confidence=gate.confidence,
                    resamples=options.resamples,
                    seed=interval_seed(run_id, gate_version, condition.id),
                )
        result = evaluate_absolute(
            condition,
            run_id=run_id,
            observed=value,
            n=n,
            cases=cases,
            hits=hits,
            spans=spans,
            interval=interval,
            note=note,
            skip_reason=skip_reason,
        )
        if result.outcome is ConditionOutcome.INCONCLUSIVE and observed is not None:
            extra = suggested_note(observed, condition, confidence=gate.confidence)
            if extra is not None:
                result = result.model_copy(update={"reason": f"{result.reason}; {extra}"})
    if excluded:
        result = result.model_copy(update={"quarantined_cases_excluded": len(excluded)})
    result, calibration = apply_judge_calibration(
        result,
        condition,
        judge=judge,
        policy=policy,
        records=calibrations,
    )
    return result, calibration, excluded


def _gate(project: LoadedProject, name: str) -> GateFile:
    loaded = project.gates.get(name)
    if loaded is None:
        raise GateNotFoundError(name, known=tuple(project.gates))
    if loaded.model.gate != name:
        raise GateCheckError(
            f"gate file '{loaded.path}' is named '{loaded.model.gate}', not '{name}'"
        )
    return loaded.model


def candidate_run(store: ResultStore, project: LoadedProject, run_id: str) -> RunManifest:
    """The run a gate may check: completed, of this project, and run with its policies.

    A run without its policies is not what gets released, so no gate decides on it.

    Raises:
        RunNotFoundError: there is no run ``run_id``.
        GateCheckError: the run is not finished, belongs to another project, or ran
            without its policies.
    """
    manifest = store.get_run(run_id)
    reason = unfinished_reason(manifest.run, requirement="only a completed run can be checked")
    if reason is not None:
        raise GateCheckError(reason)
    project_name = project.manifest.project
    if manifest.run.project != project_name:
        raise GateCheckError(
            f"run {run_id} belongs to project '{manifest.run.project}', not '{project_name}'"
        )
    if manifest.run.policies_disabled:
        raise GateCheckError(
            f"run {run_id} ran without its policies; a gate checks only a run that "
            "enforced them (run it again without --without-policies)"
        )
    return manifest


def _gate_version(project: LoadedProject, name: str, gate: GateFile) -> str:
    hashes = project.hashes
    if hashes is not None and name in hashes.gates:
        return hashes.gates[name]
    return config_hash(HashKind.GATE, gate)
