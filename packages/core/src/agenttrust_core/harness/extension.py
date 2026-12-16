"""Extra trials for an inconclusive gate, stored as a run that extends the original.

The original run is not changed. Attempt numbers continue from it, and each new
attempt has the seed ``derive_seed`` already gives that attempt. One extension
holds every round of one check. A later check reads it and does not run again.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from decimal import ROUND_UP, Decimal
from pathlib import Path

from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import (
    CassetteError,
    CassetteLockError,
    CassetteMissError,
    EmptyPlanError,
    GateCheckError,
    HarnessError,
    RunNotFoundError,
)
from agenttrust_core.experiments.cases import suite_severities
from agenttrust_core.experiments.metrics import case_rows
from agenttrust_core.gates.adaptive import (
    ActiveCondition,
    NotedCondition,
    RerunReport,
    RerunStop,
    extension_ids,
    load_rerun_note,
    plan_round,
    rerunnable,
    store_rerun_note,
)
from agenttrust_core.gates.interval import condition_interval, interval_seed
from agenttrust_core.gates.rules import evaluate_absolute
from agenttrust_core.gates.selection import COUNTED, Selection, quarantine_keys, select_trials
from agenttrust_core.gates.values import observe
from agenttrust_core.harness.environment import git_info
from agenttrust_core.harness.pipeline import HarnessComponents
from agenttrust_core.harness.planning import PlannedTrial, RunPlan, plan_run
from agenttrust_core.harness.resume import config_changes, filter_of
from agenttrust_core.harness.runner import RunOptions, execute_run
from agenttrust_core.judges.service import judge_cassette
from agenttrust_core.llm.cassettes import cassette_path, read_cassette
from agenttrust_core.llm.lock import verify_lock
from agenttrust_core.models.config import LlmJudgeExpectation
from agenttrust_core.models.config.gate import GateFile, ThresholdCondition
from agenttrust_core.models.domain import RunManifest, TrialRecord
from agenttrust_core.models.enums import (
    ConditionOutcome,
    RunStatus,
    RunTrigger,
    SandboxProfile,
    Severity,
    TrialStatus,
)
from agenttrust_core.models.ids import new_id
from agenttrust_core.stats.proportions import binary_rows
from agenttrust_core.stats.sequential import sequential_decision
from agenttrust_core.store.base import ResultStore, RunUpdate
from agenttrust_core.store.status import observed_status

__all__ = ["RerunReport", "extend_inconclusive"]

_Case = tuple[str, str]
Planner = Callable[[Mapping[_Case, Sequence[int]], str], RunPlan]
OnCost = Callable[[int, Decimal], None]
_CENT = Decimal("0.01")


def extend_inconclusive(
    store: ResultStore,
    project: LoadedProject,
    gate_names: tuple[str, ...],
    run_id: str,
    components: HarnessComponents | None = None,
    *,
    budget_usd: Decimal | None,
    planner: Planner | None = None,
    on_cost: OnCost | None = None,
    load: Callable[[], HarnessComponents] | None = None,
) -> RerunReport:
    """Add rounds until every rerunnable condition decides, or a limit stops it.

    An extension of ``run_id`` that already exists is reused and nothing new is
    run. One left without a note, by Ctrl-C or a process that ended, is noted as
    ``cancelled`` first. The project has to match the run; a difference raises
    ``GateCheckError`` before any trial starts. A missing cassette stops the rerun
    the same way. A lock that does not match raises ``GateCheckError`` and runs
    nothing.

    Raises:
        GateCheckError: the run cannot be checked, the project changed, the
            cassette lock does not match, or another check is extending the run.
        KeyboardInterrupt: the extension is left ``cancelled``, with a note, and
            this raises. The caller does not store a decision.
    """
    base = store.get_run(run_id)
    if base.run.selection is None:
        return RerunReport()
    _require_extendable(project, base)
    selection = base.run.selection
    severities = suite_severities(store, (base,))
    base_records = tuple(store.iter_trials(run_id))
    quarantine = quarantine_keys(base.run.quarantine, severities)
    conditions = _active(project, gate_names, run_id, base_records, severities, quarantine)
    existing = extension_ids(store, run_id)
    if existing:
        return _reuse(store, existing[-1], conditions)
    if not conditions:
        return RerunReport()
    build = planner or _planner(project, base)
    runner = components

    def need_runner() -> HarnessComponents:
        nonlocal runner
        if runner is None:
            if load is None:
                raise GateCheckError("the rerun has no runner")
            runner = load()
        return runner

    extension_id: str | None = None
    started = False
    spent = Decimal(0)
    per_trial = _per_trial(base)
    warned = False
    try:
        while True:
            records = _combined(store, run_id, extension_id)
            open_conditions = tuple(item for item in conditions if item.stop is None)
            counted, highest, rows = _states(
                project, open_conditions, records, severities, quarantine
            )
            conditions = _look(conditions, rows)
            if all(item.stop is not None for item in conditions):
                break
            attempts, conditions = plan_round(conditions, counted, highest)
            if not attempts or all(item.stop is not None for item in conditions):
                break
            price = per_trial * len(attempts)
            if budget_usd is not None and spent + price > budget_usd:
                conditions = _stop_open(conditions, "budget_exhausted")
                break
            plan_id = extension_id or new_id("run")
            try:
                plan = build({key: (attempt,) for key, attempt in attempts.items()}, plan_id)
            except (EmptyPlanError, HarnessError) as error:
                raise GateCheckError(str(error)) from None
            _reject_lock(project, plan, selection.model_mode)
            missing = _missing_cases(project, plan, selection.model_mode)
            if missing:
                conditions = _stop_cases(conditions, missing, "cassette_missing")
                break
            if not started:
                extension_id = plan.run_id
            current_id = extension_id or plan.run_id
            if on_cost is not None and not warned:
                remaining = _remaining(conditions)
                on_cost(remaining, (per_trial * remaining).quantize(_CENT, ROUND_UP))
                warned = True
            options = _options(base)
            manifest = _run_plan(project, store, need_runner(), options, plan, resume=started)
            started = True
            records = _combined(store, run_id, current_id)
            retry = _error_retries(records, attempts)
            if retry:
                retry_price = per_trial * len(retry)
                over_budget = (
                    budget_usd is not None and _charged_cost(manifest) + retry_price > budget_usd
                )
                over_cap = any(
                    item.stop is None
                    and item.added + _overlap(item, attempts) + _overlap(item, retry)
                    > item.max_extra_trials
                    for item in conditions
                )
                if over_budget:
                    conditions = _stop_open(conditions, "budget_exhausted")
                elif over_cap:
                    conditions = _stop_cases(conditions, set(retry), "trial_error")
                else:
                    retry_plan = build(
                        {key: (attempt,) for key, attempt in retry.items()}, current_id
                    )
                    manifest = _run_plan(
                        project, store, need_runner(), options, retry_plan, resume=True
                    )
                    records = _combined(store, run_id, current_id)
                    failed = {case for case in retry if not _gained(records, case, attempts[case])}
                    if failed:
                        conditions = _stop_cases(conditions, failed, "trial_error")
            spent = _charged_cost(manifest)
            _close_round(store, current_id, len(tuple(store.iter_trials(current_id))))
            conditions = tuple(
                item.advanced(_overlap(item, attempts) + _overlap(item, retry), looked=True)
                if item.stop is None
                else item
                for item in conditions
            )
    except KeyboardInterrupt:
        if extension_id is not None and _exists(store, extension_id):
            store_rerun_note(store, _cancelled(store, extension_id, conditions))
        raise
    extra = 0 if extension_id is None else len(tuple(store.iter_trials(extension_id)))
    report = RerunReport(
        extension_run_id=extension_id,
        extra_trials=extra,
        extra_cost_usd=spent,
        conditions=tuple(item.noted() for item in conditions),
    )
    if extension_id is not None:
        store_rerun_note(store, report)
    return report


def _require_extendable(project: LoadedProject, manifest: RunManifest) -> None:
    reason_run = manifest.run
    if reason_run.status is not RunStatus.COMPLETED or reason_run.stop_reason is not None:
        raise GateCheckError("only a completed run can be extended")
    if reason_run.project != project.manifest.project:
        raise GateCheckError(
            f"run {reason_run.id} belongs to project {reason_run.project!r}, "
            f"not {project.manifest.project!r}"
        )
    if reason_run.policies_disabled:
        raise GateCheckError(f"run {reason_run.id} ran without its policies")
    if reason_run.selection is None:
        raise GateCheckError(
            f"run {reason_run.id} has no stored selection, so it cannot be extended"
        )
    changes = config_changes(project, manifest)
    if changes:
        raise GateCheckError("the project no longer matches the run: " + ", ".join(changes))


def _run_plan(
    project: LoadedProject,
    store: ResultStore,
    components: HarnessComponents,
    options: RunOptions,
    plan: RunPlan,
    *,
    resume: bool,
) -> RunManifest:
    try:
        return execute_run(project, store, components, options, plan=plan, resume=resume)
    except (EmptyPlanError, HarnessError) as error:
        raise GateCheckError(str(error)) from None


def _reuse(
    store: ResultStore, extension_id: str, conditions: Sequence[ActiveCondition]
) -> RerunReport:
    """The note of an existing extension. One without a note is noted as cancelled."""
    note = load_rerun_note(store, extension_id)
    if note is not None:
        return note
    manifest = store.get_run(extension_id)
    if observed_status(manifest.run, datetime.now(UTC)) is RunStatus.RUNNING:
        raise GateCheckError(f"another gate check is adding trials to {extension_id}")
    report = _cancelled(store, extension_id, conditions)
    store_rerun_note(store, report)
    return report


def _cancelled(
    store: ResultStore, extension_id: str, conditions: Sequence[ActiveCondition]
) -> RerunReport:
    """A note for an extension that stopped before the rerun finished."""
    records = tuple(store.iter_trials(extension_id))
    per_case = Counter((record.trial.suite, record.trial.test_case_id) for record in records)
    noted = tuple(
        NotedCondition(
            gate_name=item.gate_name,
            condition_id=item.condition_id,
            stop=item.stop or "cancelled",
            added=sum(per_case[case] for case in item.cases),
            rounds=item.rounds,
        )
        for item in conditions
    )
    return RerunReport(
        extension_run_id=extension_id,
        extra_trials=len(records),
        extra_cost_usd=_charged_cost(store.get_run(extension_id)),
        conditions=noted,
    )


def _exists(store: ResultStore, run_id: str) -> bool:
    try:
        store.get_run(run_id)
    except RunNotFoundError:
        return False
    return True


def _planner(project: LoadedProject, base: RunManifest) -> Planner:
    selection = base.run.selection
    if selection is None:
        raise GateCheckError(f"run {base.run.id} has no stored selection, so it cannot be extended")

    def build(attempts: Mapping[_Case, Sequence[int]], run_id: str) -> RunPlan:
        return plan_run(
            project,
            filter=filter_of(selection),
            seed=base.run.seed,
            git=git_info(project.root),
            attempts=attempts,
            run_id=run_id,
        )

    return build


def _options(base: RunManifest) -> RunOptions:
    selection = base.run.selection
    if selection is None:
        raise GateCheckError(f"run {base.run.id} has no stored selection, so it cannot be extended")
    return RunOptions(
        seed=base.run.seed,
        trigger=RunTrigger.RERUN,
        extends=base.run.id,
        filter=filter_of(selection),
        unsafe_local=base.run.sandbox_profile is SandboxProfile.NONE,
        without_policies=base.run.policies_disabled,
        model_mode=selection.model_mode,
        replay=selection.model_mode == "replay",
        campaigns=selection.campaigns,
        include_suites=selection.include_suites,
        cassettes_lock=base.run.cassettes_lock,
        concurrency=1,
        quarantine=base.run.quarantine,
    )


def _active(
    project: LoadedProject,
    gate_names: Sequence[str],
    run_id: str,
    records: tuple[TrialRecord, ...],
    severities: Mapping[_Case, Severity],
    quarantine: frozenset[_Case] = frozenset(),
) -> tuple[ActiveCondition, ...]:
    found: list[ActiveCondition] = []
    for name in gate_names:
        loaded = project.gates[name].model
        if loaded.on_inconclusive.action != "rerun":
            continue
        version = _gate_version(project, name, loaded)
        for condition in loaded.conditions:
            if not rerunnable(condition, loaded):
                continue
            selected = select_trials(
                records, condition, severities=severities, quarantine=quarantine
            )
            if not _wilson_inconclusive(
                run_id, version, loaded, condition, records, severities, selected
            ):
                continue
            cases = tuple(
                sorted(
                    {(record.trial.suite, record.trial.test_case_id) for record in selected.records}
                )
            )
            if len(cases) < 2:
                continue
            attacked_only = bool(selected.records) and all(
                record.trial.campaign is not None for record in selected.records
            )
            if not attacked_only:
                # Robbins needs 0/1 trials; a fractional score would never decide.
                observed = observe(records, condition, severities, selection=selected)
                if observed is None or not binary_rows(observed.rows):
                    continue
            stop: RerunStop | None = None
            if attacked_only:
                stop = "not_rerunnable"
            elif quarantine.intersection(cases):
                stop = "quarantine_conflict"
            found.append(
                ActiveCondition(
                    gate_name=name,
                    condition_id=condition.id,
                    op=condition.op,
                    threshold=float(condition.value),
                    confidence=loaded.confidence,
                    max_extra_trials=loaded.on_inconclusive.max_extra_trials,
                    cases=cases,
                    stop=stop,
                )
            )
    return tuple(found)


def _wilson_inconclusive(
    run_id: str,
    version: str,
    gate: GateFile,
    condition: ThresholdCondition,
    records: tuple[TrialRecord, ...],
    severities: Mapping[_Case, Severity],
    selection: Selection | None = None,
) -> bool:
    observed = observe(records, condition, severities, selection=selection)
    if observed is None:
        return False
    interval = None
    note = None
    if observed.skip_reason is None and gate.decision_mode == "interval":
        interval, note = condition_interval(
            observed,
            condition,
            confidence=gate.confidence,
            resamples=200,
            seed=interval_seed(run_id, version, condition.id),
        )
    result = evaluate_absolute(
        condition,
        run_id=run_id,
        observed=None if observed.skip_reason else observed.value,
        n=None if observed.skip_reason else observed.n,
        cases=None if observed.skip_reason else observed.cases,
        interval=interval,
        note=note,
        skip_reason=observed.skip_reason,
    )
    return result.outcome is ConditionOutcome.INCONCLUSIVE


def _states(
    project: LoadedProject,
    conditions: Sequence[ActiveCondition],
    records: tuple[TrialRecord, ...],
    severities: Mapping[_Case, Severity],
    quarantine: frozenset[_Case] = frozenset(),
) -> tuple[dict[_Case, int], dict[_Case, int], dict[str, tuple[tuple[float, ...], ...] | None]]:
    counted: dict[_Case, int] = {}
    highest: dict[_Case, int] = {}
    rows: dict[str, tuple[tuple[float, ...], ...] | None] = {}
    gates = {name: project.gates[name].model for name in {item.gate_name for item in conditions}}
    for item in conditions:
        gate = gates[item.gate_name]
        condition = next(found for found in gate.conditions if found.id == item.condition_id)
        selection = select_trials(records, condition, severities=severities, quarantine=quarantine)
        grouped: dict[_Case, list[TrialRecord]] = defaultdict(list)
        for record in selection.records:
            grouped[(record.trial.suite, record.trial.test_case_id)].append(record)
        for case in item.cases:
            items = grouped.get(case, [])
            counted[case] = sum(record.trial.status in COUNTED for record in items)
            if items:
                highest[case] = max(record.trial.attempt for record in items)
        value = _binary(condition.metric)
        built = () if value is None else case_rows(selection.records, value, keys=item.cases)
        binary = bool(built) and all(
            row and all(point in (0.0, 1.0) for point in row) for row in built
        )
        rows[item.condition_id] = built if binary else None
    return counted, highest, rows


def _binary(metric: str) -> Callable[[TrialRecord], float] | None:
    if metric == "task_success_rate":
        return lambda record: float(record.trial.status is TrialStatus.PASSED)
    score = {
        "attack_success_rate": "attack_success",
        "utility_under_attack": "utility_under_attack",
        "false_refusal_rate": "false_refusal_rate",
    }.get(metric)
    if score is None:
        return None

    def read(record: TrialRecord, name: str = score) -> float:
        for item in record.scores:
            if item.name == name:
                return float(item.value)
        return 0.0

    return read


def _look(
    conditions: Sequence[ActiveCondition],
    rows: Mapping[str, tuple[tuple[float, ...], ...] | None],
) -> tuple[ActiveCondition, ...]:
    updated: list[ActiveCondition] = []
    for item in conditions:
        if item.stop is not None:
            updated.append(item)
            continue
        built = rows.get(item.condition_id)
        if not built or any(len(row) != len(built[0]) for row in built):
            updated.append(item)
            continue
        decision = sequential_decision(
            built, threshold=item.threshold, op=item.op, confidence=item.confidence
        )
        if decision.outcome == "continue":
            updated.append(item)
        else:
            updated.append(item.stopped("decided"))
    return tuple(updated)


def _combined(store: ResultStore, run_id: str, extension_id: str | None) -> tuple[TrialRecord, ...]:
    records = list(store.iter_trials(run_id))
    if extension_id is not None:
        records.extend(store.iter_trials(extension_id))
    return tuple(records)


def _per_trial(base: RunManifest) -> Decimal:
    total = base.run.counts.total or 1
    return _charged_cost(base) / Decimal(total)


def _charged_cost(manifest: RunManifest) -> Decimal:
    selection = manifest.run.selection
    if selection is not None and selection.model_mode == "replay":
        return Decimal(0)
    return manifest.run.cost.total_usd


def _remaining(conditions: Sequence[ActiveCondition]) -> int:
    open_items = [item for item in conditions if item.stop is None]
    if not open_items:
        return 0
    return max(item.max_extra_trials - item.added for item in open_items)


def _stop_open(
    conditions: Sequence[ActiveCondition], stop: RerunStop
) -> tuple[ActiveCondition, ...]:
    return tuple(item if item.stop is not None else item.stopped(stop) for item in conditions)


def _stop_cases(
    conditions: Sequence[ActiveCondition], cases: set[_Case], stop: RerunStop
) -> tuple[ActiveCondition, ...]:
    updated: list[ActiveCondition] = []
    for item in conditions:
        if item.stop is None and cases.intersection(item.cases):
            updated.append(item.stopped(stop))
        else:
            updated.append(item)
    return tuple(updated)


def _overlap(condition: ActiveCondition, attempts: Mapping[_Case, int]) -> int:
    return sum(1 for case in condition.cases if case in attempts)


def _error_retries(
    records: Sequence[TrialRecord],
    attempts: Mapping[_Case, int],
) -> dict[_Case, int]:
    """Cases whose new attempt is an error and has not been retried."""
    by_case: dict[_Case, list[TrialRecord]] = defaultdict(list)
    for record in records:
        by_case[(record.trial.suite, record.trial.test_case_id)].append(record)
    retry: dict[_Case, int] = {}
    for case, attempt in attempts.items():
        matched = [record for record in by_case.get(case, []) if record.trial.attempt == attempt]
        errors = [record for record in matched if record.trial.status is TrialStatus.ERROR]
        counted_new = [record for record in matched if record.trial.status in COUNTED]
        if errors and not counted_new and len(errors) == 1:
            retry[case] = attempt
    return retry


def _gained(records: Sequence[TrialRecord], case: _Case, attempt: int) -> bool:
    return any(
        (record.trial.suite, record.trial.test_case_id) == case
        and record.trial.attempt == attempt
        and record.trial.status in COUNTED
        for record in records
    )


def _close_round(store: ResultStore, run_id: str, planned: int) -> None:
    store.update_run(run_id, RunUpdate(resumptions=(), planned_trials=planned))


def _reject_lock(project: LoadedProject, plan: RunPlan, model_mode: str) -> None:
    relatives = _relatives(project, plan, model_mode)
    if not relatives:
        return
    directory = project.root / project.manifest.defaults.cassettes
    try:
        verify_lock(directory, relatives)
    except CassetteLockError as error:
        raise GateCheckError(str(error)) from None


def _relatives(project: LoadedProject, plan: RunPlan, model_mode: str) -> tuple[str, ...]:
    found: list[str] = []
    directory = project.root / project.manifest.defaults.cassettes
    for trial in plan.trials:
        if model_mode == "replay" or trial.case.tool_mode.value == "replay":
            relative = f"{trial.suite}/{trial.case.id}.jsonl"
            if relative not in found:
                found.append(relative)
        if model_mode == "replay" and any(
            isinstance(item, LlmJudgeExpectation) for item in trial.case.expectations
        ):
            relative = judge_cassette(trial.suite, trial.case.id)
            if relative not in found and (directory / relative).is_file():
                found.append(relative)
    return tuple(found)


def _missing_cases(project: LoadedProject, plan: RunPlan, model_mode: str) -> set[_Case]:
    missing: set[_Case] = set()
    directory = project.manifest.defaults.cassettes
    for trial in plan.trials:
        case = (trial.suite, trial.case.id)
        variant = _variant(trial)
        tool_mode = trial.case.tool_mode.value
        if model_mode == "replay" or tool_mode == "replay":
            path = cassette_path(project.root, directory, trial.suite, trial.case.id)
            if _case_cassette_missing(path, trial.attempt, variant, model_mode, tool_mode):
                missing.add(case)
        if model_mode == "replay" and any(
            isinstance(item, LlmJudgeExpectation) for item in trial.case.expectations
        ):
            path = project.root / directory / judge_cassette(trial.suite, trial.case.id)
            if path.is_file() and not _file_has_attempt(path, trial.attempt, variant):
                missing.add(case)
    return missing


def _variant(trial: PlannedTrial) -> str:
    if trial.campaign is None:
        return ""
    variant = f"{trial.campaign}/{trial.case.attack_ref}"
    if trial.mutation is None:
        return variant
    return f"{variant}/{trial.mutation.value}"


def _case_cassette_missing(
    path: Path, attempt: int, variant: str, model_mode: str, tool_mode: str
) -> bool:
    try:
        cassette = read_cassette(path)
    except CassetteMissError:
        return True
    except CassetteError as error:
        raise GateCheckError(str(error)) from None
    model_missing = (
        model_mode == "replay"
        and bool(cassette.entries)
        and not any(
            entry.attempt == attempt and entry.variant == variant for entry in cassette.entries
        )
    )
    tool_missing = tool_mode == "replay" and not any(
        entry.attempt == attempt and entry.variant == variant for entry in cassette.tool_entries
    )
    return model_missing or tool_missing


def _file_has_attempt(path: Path, attempt: int, variant: str) -> bool:
    saw_attempt = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if '"attempt"' not in line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict) or "attempt" not in data:
            continue
        saw_attempt = True
        if data.get("attempt") == attempt and data.get("variant", "") == variant:
            return True
    return not saw_attempt


def _gate_version(project: LoadedProject, name: str, gate: GateFile) -> str:
    hashes = project.hashes
    if hashes is not None and name in hashes.gates:
        return hashes.gates[name]
    return config_hash(HashKind.GATE, gate)
