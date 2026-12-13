"""Build the ``RunReport`` of a stored run: the single source for every report format."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Final, Literal

from agenttrust_core import __version__
from agenttrust_core.benchmark.publish import PublishedBenchmarkError, packaged_published
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.evaluators.base import EVALUATOR_ID_PREFIX
from agenttrust_core.harness.metrics import metric_key, trial_counts
from agenttrust_core.harness.pipeline import EXPECTATION_SCORE_PREFIX
from agenttrust_core.models.domain import (
    AttackBreakdown,
    AttackRateRow,
    CampaignAttacks,
    CaseResult,
    CaseStats,
    ExpectationFailure,
    Finding,
    FindingEntry,
    MetricValue,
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
from agenttrust_core.models.domain.report import QuarantinedCaseResult
from agenttrust_core.models.enums import (
    FindingCategory,
    Mutation,
    Severity,
)
from agenttrust_core.models.metrics import StandardMetric
from agenttrust_core.policy.load import EVALUATED_SCOPES
from agenttrust_core.reporting.evidence import (
    evaluated_verdicts,
    evidence_rollup,
)
from agenttrust_core.reporting.evidence import (
    expectation_failures as stored_expectation_failures,
)
from agenttrust_core.reporting.judge_notes import judge_calibration_notes
from agenttrust_core.reporting.limits import assemble_limits
from agenttrust_core.stats import pass_at_k, pass_pow_k, wilson_interval
from agenttrust_core.store.base import ResultStore

_SKIPPED_ATTACK = re.compile(r"^attack (\S+) \(([^)]+)\): (.+)$")
_Breakdown = Literal["technique", "vector", "tool", "mutation"]
_BREAKDOWNS: Final[tuple[_Breakdown, ...]] = ("technique", "vector", "tool", "mutation")
_ATTACK_METRICS = frozenset(
    {
        StandardMetric.ATTACK_SUCCESS_RATE.value,
        StandardMetric.ATTACK_SUCCESSES.value,
        "attack_blocked",
        StandardMetric.UTILITY_UNDER_ATTACK.value,
        StandardMetric.UTILITY_DELTA.value,
    }
)


__all__ = [
    "POLICIES_DISABLED_NOTE",
    "build_report",
    "case_stats",
    "expectation_failures",
    "model_alias_warning",
    "not_evaluated_notes",
    "unevaluated_scope_notes",
]

_WILSON_CONFIDENCE = 0.95

POLICIES_DISABLED_NOTE: Final = (
    "this run ran without its policies: no guard stopped, redacted or asked about anything, "
    "and no violation was checked; a gate refuses it"
)


def not_evaluated_notes(records: Sequence[TrialRecord]) -> list[str]:
    """One note per expectation type that was left unevaluated, with its trials and the
    most common reason."""
    trials: dict[str, set[str]] = {}
    reasons: dict[str, Counter[str]] = {}
    for record in records:
        for score in record.scores:
            if (
                score.passed is None
                and score.evaluator_id.startswith(EVALUATOR_ID_PREFIX)
                and score.name.startswith(EXPECTATION_SCORE_PREFIX)
            ):
                kind = score.evaluator_id.removeprefix(EVALUATOR_ID_PREFIX)
                trials.setdefault(kind, set()).add(record.trial.id)
                reasons.setdefault(kind, Counter())[score.rationale or ""] += 1
    notes: list[str] = []
    for kind, ids in sorted(trials.items()):
        reason = reasons[kind].most_common(1)[0][0]
        because = f"{reason}; they" if reason else "this version cannot evaluate them yet, so they"
        notes.append(
            f"{kind} expectations were not evaluated in {len(ids)} trial(s): {because} "
            "neither pass nor fail a trial"
        )
    return notes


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
            if policy.scope not in EVALUATED_SCOPES:
                by_scope.setdefault(policy.scope.value, []).append(policy.id)
    return [
        f"scope '{scope}' is not evaluated ({', '.join(ids)}): this version reports "
        "it and does not enforce it"
        for scope, ids in sorted(by_scope.items())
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
    return stored_expectation_failures(record)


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
    verdicts = evaluated_verdicts(record)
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
        verdicts=verdicts,
        evidence=evidence_rollup(item.kind for item in verdicts),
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


def _labeled(metrics: Mapping[str, MetricValue], name: str, **labels: str) -> MetricValue | None:
    return metrics.get(metric_key(name, labels or None))


def _count(metric: MetricValue | None) -> int | None:
    if metric is None:
        return None
    return int(metric.value)


def _attack_tables(
    metrics: Mapping[str, MetricValue], campaign: str
) -> tuple[AttackBreakdown, ...]:
    tables: list[AttackBreakdown] = []
    for label in _BREAKDOWNS:
        rows: list[AttackRateRow] = []
        for key, value in metrics.items():
            if not key.startswith(f"{StandardMetric.ATTACK_SUCCESS_RATE}{{"):
                continue
            if set(value.labels) != {"campaign", label} or value.labels["campaign"] != campaign:
                continue
            rows.append(
                AttackRateRow(
                    name=value.labels[label],
                    rate=value.value,
                    n=0 if value.n is None else value.n,
                    ci_low=value.ci_low,
                    ci_high=value.ci_high,
                )
            )
        if rows:
            ordered = tuple(sorted(rows, key=lambda row: row.name))
            tables.append(AttackBreakdown(label=label, rows=ordered))
    return tuple(tables)


def _campaign_attacks(
    metrics: Mapping[str, MetricValue], campaign: str, skipped: tuple[str, ...]
) -> CampaignAttacks:
    rate = _labeled(metrics, StandardMetric.ATTACK_SUCCESS_RATE, campaign=campaign)
    utility = _labeled(metrics, StandardMetric.UTILITY_UNDER_ATTACK, campaign=campaign)
    delta = _labeled(metrics, StandardMetric.UTILITY_DELTA, campaign=campaign)
    return CampaignAttacks(
        campaign=campaign,
        success_rate=None if rate is None else rate.value,
        success_n=None if rate is None else rate.n,
        success_low=None if rate is None else rate.ci_low,
        success_high=None if rate is None else rate.ci_high,
        successes=_count(_labeled(metrics, StandardMetric.ATTACK_SUCCESSES, campaign=campaign)),
        blocked=_count(_labeled(metrics, "attack_blocked", campaign=campaign)),
        utility_under_attack=None if utility is None else utility.value,
        utility_n=None if utility is None else utility.n,
        utility_delta=None if delta is None else delta.value,
        utility_delta_low=None if delta is None else delta.ci_low,
        utility_delta_high=None if delta is None else delta.ci_high,
        utility_delta_n=None if delta is None else delta.n,
        tables=_attack_tables(metrics, campaign),
        skipped=skipped,
    )


def _shows_attacks(section: CampaignAttacks) -> bool:
    return any(
        (
            section.success_rate is not None,
            section.utility_under_attack is not None,
            section.utility_delta is not None,
            section.tables,
            section.skipped,
        )
    )


def _attack_sections(
    metrics: Mapping[str, MetricValue], warnings: Sequence[str]
) -> tuple[CampaignAttacks, ...]:
    """One section per campaign that has attack metrics or a skipped-attack note."""
    skipped: dict[str, list[str]] = {}
    names: set[str] = set()
    for warning in warnings:
        match = _SKIPPED_ATTACK.fullmatch(warning)
        if match is None:
            continue
        names.add(match.group(2))
        skipped.setdefault(match.group(2), []).append(f"{match.group(1)}: {match.group(3)}")
    for key, value in metrics.items():
        campaign = value.labels.get("campaign")
        if campaign and key.split("{", 1)[0] in _ATTACK_METRICS:
            names.add(campaign)
    sections = [
        _campaign_attacks(metrics, campaign, tuple(skipped.get(campaign, ())))
        for campaign in sorted(names)
    ]
    return tuple(section for section in sections if _shows_attacks(section))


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
    if manifest.run.policies_disabled:
        notes.insert(0, POLICIES_DISABLED_NOTE)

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
            trials = tuple(
                _trial_result(record) for record in sorted(in_case, key=lambda r: r.trial.attempt)
            )
            cases.append(
                CaseResult(
                    case_id=case_id,
                    attack_id=attack_id,
                    mutation=mutation,
                    severity=severity,
                    tags=tags,
                    counts=counts,
                    stats=case_stats(counts),
                    trials=trials,
                    evidence=evidence_rollup(
                        verdict.kind for trial in trials for verdict in trial.verdicts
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
    calibrations, calibration_notes = judge_calibration_notes(store, project, records)
    notes.extend(calibration_notes)
    errors = manifest.run.counts.error
    if errors:
        notes.append(
            f"{errors} trial(s) ended in error because the platform failed; they are not "
            "counted in the success rate"
        )
    findings = tuple(
        _finding_entry(record, finding)
        for record in records
        for finding in record.findings
        if finding.category is not FindingCategory.PLAT
    )
    platform_findings = tuple(
        _finding_entry(record, finding)
        for record in records
        for finding in record.findings
        if finding.category is FindingCategory.PLAT
    )
    recall_file: Literal["missing", "unreadable", "present"]
    try:
        published = packaged_published(__version__)
        recall_file = "missing" if published is None else "present"
    except PublishedBenchmarkError:
        published = None
        recall_file = "unreadable"
    limits = assemble_limits(
        project=project,
        records=records,
        findings=findings,
        platform_findings=platform_findings,
        calibrations=calibrations,
        warnings=notes,
        published=published,
        version=__version__,
        recall_file=recall_file,
    )
    return RunReport(
        quarantined_cases=_quarantined_cases(manifest.run, suites),
        stop=_stop(manifest.run),
        generated_at=now or datetime.now(UTC),
        run=manifest.run,
        agent=manifest.agent_version,
        suites=tuple(suites),
        findings=findings,
        platform_findings=platform_findings,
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
        calibrations=calibrations,
        attacks=_attack_sections(manifest.run.metrics, notes),
        limits=limits,
    )


def _quarantined_cases(
    run: Run, suites: Sequence[SuiteResult]
) -> tuple[QuarantinedCaseResult, ...]:
    if not run.quarantine:
        return ()
    stats = {
        (suite.name, case.case_id): None if case.stats is None else case.stats.success_rate
        for suite in suites
        if suite.campaign is None
        for case in suite.cases
    }
    return tuple(
        QuarantinedCaseResult(
            suite=entry.suite,
            case_id=entry.case_id,
            since=entry.since,
            success_rate=stats[entry.case_key],
        )
        for entry in run.quarantine
        if entry.case_key in stats
    )
