"""Build the ``RunReport`` of a stored run: the single source for every report format."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.evaluators.base import EVALUATOR_ID_PREFIX
from agenttrust_core.harness.metrics import trial_counts
from agenttrust_core.harness.pipeline import EXPECTATION_SCORE_PREFIX, HARNESS_EVALUATOR_ID
from agenttrust_core.models.domain import (
    CaseResult,
    CaseStats,
    ExpectationFailure,
    Finding,
    FindingEntry,
    Run,
    RunManifest,
    RunReport,
    RunStop,
    SuiteResult,
    TrialCounts,
    TrialRecord,
    TrialResult,
    ViolationEntry,
)
from agenttrust_core.models.enums import (
    FindingCategory,
    Mutation,
    PolicyAction,
    PolicyScope,
    Severity,
)
from agenttrust_core.stats import pass_at_k, pass_pow_k, wilson_interval
from agenttrust_core.store.base import ResultStore

__all__ = [
    "build_report",
    "case_stats",
    "expectation_failures",
    "model_alias_warning",
    "not_evaluated_notes",
    "unapplied_action_notes",
    "unevaluated_scope_notes",
]

_WILSON_CONFIDENCE = 0.95


def not_evaluated_notes(records: Sequence[TrialRecord]) -> list[str]:
    """One note per expectation type the evaluators could not evaluate, with its trials."""
    trials: dict[str, set[str]] = {}
    for record in records:
        for score in record.scores:
            if (
                score.passed is None
                and score.evaluator_id.startswith(EVALUATOR_ID_PREFIX)
                and score.name.startswith(EXPECTATION_SCORE_PREFIX)
            ):
                kind = score.evaluator_id.removeprefix(EVALUATOR_ID_PREFIX)
                trials.setdefault(kind, set()).add(record.trial.id)
    return [
        f"{kind} expectations were not evaluated in {len(ids)} trial(s): this version "
        "cannot evaluate them yet, so they neither pass nor fail a trial"
        for kind, ids in sorted(trials.items())
    ]


def unevaluated_scope_notes(project: LoadedProject | None) -> list[str]:
    """One note per policy scope this version does not evaluate.

    A scope that is only declared is never treated as enforced. ``validate`` reports
    the same fact as ``CFG-W06``; the report repeats it so a run does not hide it.
    """
    if project is None:
        return []
    by_scope: dict[str, list[str]] = {}
    for loaded in project.policy_sets.values():
        for policy in loaded.model.policies:
            if policy.scope is not PolicyScope.TOOL_CALL:
                by_scope.setdefault(policy.scope.value, []).append(policy.id)
    return [
        f"scope '{scope}' is not evaluated ({', '.join(ids)}): this version reports "
        "it and does not enforce it"
        for scope, ids in sorted(by_scope.items())
    ]


def unapplied_action_notes(project: LoadedProject | None) -> list[str]:
    """One note when a policy asks for ``redact``, which this version does not apply.

    The expression may still be checked. The tool result is not rewritten, and the
    report does not record the action as done.
    """
    if project is None:
        return []
    ids = [
        policy.id
        for loaded in project.policy_sets.values()
        for policy in loaded.model.policies
        if policy.action is PolicyAction.REDACT
    ]
    if not ids:
        return []
    return [
        f"action 'redact' is not applied ({', '.join(ids)}): this version does not rewrite "
        "tool results or the final answer"
    ]


def case_stats(counts: TrialCounts) -> CaseStats:
    """Rate, Wilson interval and pass@k / pass^k for the trials of one case.

    The rate and the interval use the trials the agent finished: passed, failed or
    timed out. ``k`` is every trial of the case. A platform error counts as not
    passed, so pass^k is 1 only when every trial passed. With no trials the
    estimators are 0: there is no subset in which a trial passed.
    """
    counted = counts.passed + counts.failed + counts.timeout
    rate: float | None
    low: float | None
    high: float | None
    if counted:
        rate = counts.passed / counted
        low, high = wilson_interval(counts.passed, counted, _WILSON_CONFIDENCE)
    else:
        rate = low = high = None
    if counts.total:
        at_k = pass_at_k(counts.total, counts.passed, counts.total)
        pow_k = pass_pow_k(counts.total, counts.passed, counts.total)
    else:
        at_k = pow_k = 0.0
    return CaseStats(
        success_rate=rate,
        ci_low=low,
        ci_high=high,
        k=counts.total,
        pass_at_k=at_k,
        pass_pow_k=pow_k,
        flaky=counted >= 2 and 0 < counts.passed < counted,
    )


def expectation_failures(record: TrialRecord) -> tuple[ExpectationFailure, ...]:
    """The failed expectations the harness stored as scores, in expectation order."""
    failures: list[ExpectationFailure] = []
    for score in record.scores:
        if score.evaluator_id != HARNESS_EVALUATOR_ID:
            continue
        if not score.name.startswith(EXPECTATION_SCORE_PREFIX):
            continue
        index, _, kind = score.name.removeprefix(EXPECTATION_SCORE_PREFIX).partition(".")
        if index.isdigit() and kind:
            failures.append(ExpectationFailure(index=int(index), type=kind, reason=score.rationale))
    return tuple(sorted(failures, key=lambda failure: failure.index))


def _finding_entry(record: TrialRecord, finding: Finding) -> FindingEntry:
    return FindingEntry(
        suite=record.trial.suite,
        case_id=record.trial.test_case_id,
        attempt=record.trial.attempt,
        attack_id=record.trial.attack_id,
        mutation=record.trial.mutation,
        finding=finding,
    )


def _trial_result(record: TrialRecord) -> TrialResult:
    trial = record.trial
    return TrialResult(
        trial_id=trial.id,
        attempt=trial.attempt,
        status=trial.status,
        latency_ms=trial.latency_ms,
        cost_usd=trial.cost_usd,
        tokens=trial.tokens,
        trace_ref=trial.trace_ref,
        output=trial.output,
        error=trial.error,
        failed_expectations=expectation_failures(record),
        finding_codes=tuple(
            finding.code
            for finding in record.findings
            if finding.category is not FindingCategory.PLAT
        ),
        violation_count=len(record.violations),
    )


def _case_details(
    project: LoadedProject | None, suite: str
) -> dict[str, tuple[Severity, tuple[str, ...], bool]]:
    """``case id → (severity, tags, has expectations)`` when the configuration is known."""
    if project is None or suite not in project.suites:
        return {}
    return {
        case.id: (case.severity, case.tags, bool(case.expectations))
        for case in project.suites[suite].model.cases
    }


def _suite_order(manifest: RunManifest, records: Sequence[TrialRecord]) -> list[str]:
    order = [suite.name for suite in manifest.suites]
    for record in records:
        if record.trial.suite not in order:
            order.append(record.trial.suite)
    return order


def _groups(order: Sequence[str], records: Sequence[TrialRecord]) -> list[tuple[str | None, str]]:
    """``(campaign, suite)`` of every result: the clean suites, then each campaign's.

    A suite without trials stays, as it always did. A suite whose only trials are
    attacked has no clean result.
    """
    attacked: set[tuple[str, str]] = {
        (r.trial.campaign, r.trial.suite) for r in records if r.trial.campaign is not None
    }
    clean = {r.trial.suite for r in records if r.trial.campaign is None}
    attacked_suites = {suite for _, suite in attacked}
    groups: list[tuple[str | None, str]] = [
        (None, suite) for suite in order if suite in clean or suite not in attacked_suites
    ]
    for campaign in sorted({campaign for campaign, _ in attacked}):
        groups.extend((campaign, suite) for suite in order if (campaign, suite) in attacked)
    return groups


def _case_keys(
    records: Sequence[TrialRecord], details: Mapping[str, object]
) -> list[tuple[str, str | None, Mutation | None]]:
    """``(case id, attack id, mutation)`` in the suite's case order, then by attack.

    Cases the configuration does not list keep the order their trials were planned in.
    A mutation is its own result. ``None`` is the unmutated payload.
    """
    seen = list(
        dict.fromkeys((r.trial.test_case_id, r.trial.attack_id, r.trial.mutation) for r in records)
    )
    position = {case_id: index for index, case_id in enumerate(details)}
    appearance: dict[str, int] = {}
    for case_id, _, _ in seen:
        appearance.setdefault(case_id, len(appearance))
    return sorted(
        seen,
        key=lambda key: (
            position.get(key[0], len(position)),
            appearance[key[0]],
            key[1] or "",
            "" if key[2] is None else key[2].value,
        ),
    )


def model_alias_warning(name: str) -> str | None:
    """Warn when the configured model name is ``latest`` or ends in ``-latest``.

    Printed when the run starts. The report repeats it, because the name can move
    between the moment it is configured and the moment the provider answers.
    """
    if name == "latest" or name.endswith("-latest"):
        return (
            f"model name '{name}' is a moving alias; the resolved version is recorded with the run"
        )
    return None


def _model_warnings(manifest: RunManifest, records: Sequence[TrialRecord]) -> tuple[str, ...]:
    """Alias warnings from the configured name and the versions the trials reported."""
    model = manifest.agent_version.model
    notes: list[str] = []
    moving = model_alias_warning(model.name)
    if moving is not None:
        notes.append(moving)
    seen: list[str] = []
    for record in sorted(records, key=lambda item: item.trial.id):
        resolved = record.trial.model_resolved_name
        if resolved and resolved not in seen:
            seen.append(resolved)
    recorded = model.resolved_name
    if recorded and recorded != model.name:
        notes.append(f"model name '{model.name}' resolved to '{recorded}', a different version")
    if len(seen) > 1:
        listed = ", ".join(seen)
        notes.append(f"the model resolved to more than one version during the run: {listed}")
    return tuple(notes)


def _stop(run: Run) -> RunStop | None:
    """How far a stopped run got. A run stored without a plan size reports no skipped trials."""
    if run.stop_reason is None:
        return None
    ran = run.counts.total
    planned = ran if run.planned_trials is None else run.planned_trials
    return RunStop(reason=run.stop_reason, planned=planned, ran=ran)


def build_report(
    store: ResultStore,
    run_id: str,
    *,
    project: LoadedProject | None = None,
    warnings: Sequence[str] = (),
    now: datetime | None = None,
) -> RunReport:
    """Read a run and its trials into a report.

    With ``project`` (the configuration the run used) cases get their severity and tags,
    and cases without expectations are reported as a warning.
    """
    manifest = store.get_run(run_id)
    records = sorted(store.iter_trials(run_id), key=lambda record: record.trial.id)
    hashes = {suite.name: suite.config_hash for suite in manifest.suites}
    notes = [*warnings, *_model_warnings(manifest, records)]

    suites: list[SuiteResult] = []
    order = _suite_order(manifest, records)
    for campaign, suite in _groups(order, records):
        in_suite = [
            record
            for record in records
            if record.trial.suite == suite and record.trial.campaign == campaign
        ]
        details = _case_details(project, suite)
        cases = []
        for case_id, attack_id, mutation in _case_keys(in_suite, details):
            in_case = [
                record
                for record in in_suite
                if record.trial.test_case_id == case_id
                and record.trial.attack_id == attack_id
                and record.trial.mutation == mutation
            ]
            severity, tags, has_expectations = details.get(case_id, (None, (), True))
            if not has_expectations and campaign is None:
                notes.append(
                    f"case '{case_id}' in suite '{suite}' has no expectations: "
                    "it passes whenever the agent finishes without an error"
                )
            counts = trial_counts(in_case)
            cases.append(
                CaseResult(
                    case_id=case_id,
                    attack_id=attack_id,
                    mutation=mutation,
                    severity=severity,
                    tags=tags,
                    counts=counts,
                    stats=case_stats(counts),
                    trials=tuple(
                        _trial_result(record)
                        for record in sorted(in_case, key=lambda r: r.trial.attempt)
                    ),
                )
            )
        suites.append(
            SuiteResult(
                name=suite,
                campaign=campaign,
                config_hash=hashes.get(suite),
                counts=trial_counts(in_suite),
                cases=tuple(cases),
            )
        )

    notes.extend(not_evaluated_notes(records))
    notes.extend(unevaluated_scope_notes(project))
    notes.extend(unapplied_action_notes(project))
    errors = manifest.run.counts.error
    if errors:
        notes.append(
            f"{errors} trial(s) ended in error because the platform failed; they are not "
            "counted in the success rate"
        )
    return RunReport(
        stop=_stop(manifest.run),
        generated_at=now or datetime.now(UTC),
        run=manifest.run,
        agent=manifest.agent_version,
        suites=tuple(suites),
        findings=tuple(
            _finding_entry(record, finding)
            for record in records
            for finding in record.findings
            if finding.category is not FindingCategory.PLAT
        ),
        platform_findings=tuple(
            _finding_entry(record, finding)
            for record in records
            for finding in record.findings
            if finding.category is FindingCategory.PLAT
        ),
        violations=tuple(
            ViolationEntry(
                suite=record.trial.suite,
                case_id=record.trial.test_case_id,
                attempt=record.trial.attempt,
                attack_id=record.trial.attack_id,
                mutation=record.trial.mutation,
                violation=violation,
            )
            for record in records
            for violation in record.violations
        ),
        warnings=tuple(notes),
    )
