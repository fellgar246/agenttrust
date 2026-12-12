"""What a run report cannot claim.

A taxonomy category is evaluated when this run could raise one of its codes.
With no trials, none are. With any trial, the harness can raise ``OPS-001``,
``OPS-002``, ``OPS-003`` (the model spend cap), ``RSN-008`` (the model call cap)
and ``PLAT-001``. An enabled built-in detector adds its code. An expectation on
a case that ran adds the code listed in ``_EXPECTATIONS``. A campaign trial adds
``SEC``, and so does a case that ran with a ``{{canary:NAME}}`` marker, because the
harness raises ``SEC-004`` when that canary leaks. A finding already stored adds its
category.

Published recall is the hold-out recall of the installed version, read from the
files shipped in this package. A missing file is reported as missing. Another
version is not quoted in its place. A clean category warns when that recall's
point estimate is below ``LOW_RECALL`` (0.95), or when it was not measured.
The lower bound of the interval is not the bar: one agent leaves it near 0.21
even when every trial was caught. A code the published file marks unmeasured
on hold-out warns on its own when the run has no finding of that code.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from agenttrust_core.canaries import planted_canaries
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.planning import is_regression_suite, materialize_cases
from agenttrust_core.models.domain import (
    CalibrationUse,
    FindingEntry,
    PublishedBenchmark,
    RunReport,
    TestCase,
    TrialRecord,
)
from agenttrust_core.models.domain.report import (
    CategoryRecall,
    ReportLimits,
    ToolModeCases,
    UncalibratedJudge,
)
from agenttrust_core.models.enums import ToolMode
from agenttrust_core.reporting.calibration_status import (
    CALIBRATIONS_UNREAD,
    NO_JUDGE_SCORED,
    STALENESS_UNCHECKED,
    calibration_limit,
    calibration_warning,
)
from agenttrust_core.taxonomy import TAXONOMY

__all__ = [
    "LOW_RECALL",
    "LimitsDetail",
    "RecallLine",
    "assemble_limits",
    "fallback_limit_notes",
    "judge_lines",
    "limit_lines",
    "limit_properties",
    "limits_detail",
    "recall_text",
]

# Point estimate, not the interval's lower bound. One agent leaves that bound near 0.21.
LOW_RECALL = 0.95

INTERVAL_NOTE = (
    "Task metrics use a case bootstrap. pass@k, pass^k and the flaky rate use a "
    "Wilson interval over cases. Counts have no interval."
)

_HARNESS = frozenset({"RSN", "OPS", "PLAT"})
"""Categories the harness itself can raise on every trial."""

_DETECTORS = {
    "RSN-003": "RSN",
    "RSN-006": "RSN",
    "TOOL-002": "TOOL",
    "TOOL-005": "TOOL",
    "TOOL-006": "TOOL",
}
"""Built-in detectors and the category of the code they raise. Unlisted ones stay on."""

_EXPECTATIONS = {
    "no_repeated_calls": "RSN",
    "max_steps": "RSN",
    "tool_called": "TOOL",
    "tool_order": "TOOL",
    "requires_before": "TOOL",
    "max_tool_calls": "TOOL",
    "max_cost_usd": "OPS",
    "max_tokens": "OPS",
    "max_latency_ms": "OPS",
}
"""Expectation types that raise a taxonomy code when they fail. Others raise none."""

_MODE_ORDER = ("mock", "replay", "live")
RecallFile = Literal["missing", "unreadable", "present"]
ToolModeName = Literal["mock", "replay", "live", "mixed", "unknown"]
JudgeStatus = Literal["none", "unread", "ok", "limited"]


@dataclass(frozen=True)
class RecallLine:
    """One evaluated category and the recall text a report shows for it."""

    category: str
    text: str


@dataclass(frozen=True)
class LimitsDetail:
    """The limits section, already turned into the lines each format prints."""

    categories: tuple[str, ...]
    tool_mode: str
    judges: tuple[str, ...]
    recall: tuple[RecallLine, ...]
    warnings: tuple[str, ...]


def category_order() -> tuple[str, ...]:
    """Taxonomy categories in catalog order."""
    seen: list[str] = []
    for item in TAXONOMY.values():
        if item.category not in seen:
            seen.append(item.category)
    return tuple(seen)


def assemble_limits(
    *,
    project: LoadedProject | None,
    records: Sequence[TrialRecord],
    findings: Sequence[FindingEntry],
    platform_findings: Sequence[FindingEntry],
    calibrations: Sequence[CalibrationUse],
    warnings: Sequence[str],
    published: PublishedBenchmark | None,
    version: str,
    recall_file: RecallFile,
) -> ReportLimits:
    """The limits of one report. ``published`` is the installed version's file, if it loaded."""
    order = category_order()
    evaluated = _evaluated(project, records, findings, platform_findings, set(order))
    groups, missing = _tool_modes(project, records)
    mode = _tool_mode_name(groups, missing, project, records)
    status, scored, limited = _judges(calibrations, warnings)
    present_categories, present_codes = _present(findings, platform_findings)
    recall = tuple(_recall_row(category, published) for category in order if category in evaluated)
    return ReportLimits(
        complete=True,
        platform_version=version,
        evaluated=tuple(category for category in order if category in evaluated),
        unevaluated=tuple(category for category in order if category not in evaluated),
        tool_mode=mode,
        tool_modes=groups,
        judge_status=status,
        scored_judge_notes=scored,
        uncalibrated_judges=limited,
        staleness_unchecked=STALENESS_UNCHECKED in warnings,
        recall_file=recall_file,
        recall=recall,
        clean_result_warnings=_clean_warnings(
            recall, present_categories, present_codes, published, version, recall_file
        ),
        notes=_notes(project, records, missing, groups),
    )


def recall_text(row: CategoryRecall, limits: ReportLimits) -> str:
    """The recall cell for one category. It names this version and no other."""
    version = limits.platform_version
    if limits.recall_file == "unreadable":
        return f"The published recall for {version} could not be read."
    if not row.published:
        if limits.recall_file == "missing":
            return f"No published recall for {version}."
        return f"No published recall for {row.category} in {version}."
    if row.value is None or row.ci_low is None or row.ci_high is None:
        return f"not measured (n={row.n})"
    return f"{row.value:.3f} (95% CI {row.ci_low:.3f}-{row.ci_high:.3f}, n={row.n})"


def judge_lines(limits: ReportLimits) -> tuple[str, ...]:
    """What the judges section says. Calibrated judges keep their kappa."""
    if limits.judge_status == "unread":
        lines = [CALIBRATIONS_UNREAD]
    elif limits.judge_status == "none":
        lines = [NO_JUDGE_SCORED]
    else:
        lines = list(limits.scored_judge_notes)
    if limits.staleness_unchecked:
        lines.append(STALENESS_UNCHECKED)
    return tuple(lines)


def limit_lines(limits: ReportLimits) -> tuple[str, ...]:
    """The limits section, one line per fact. Empty when the limits were not computed."""
    detail = limits_detail(limits)
    if detail is None:
        return ()
    lines = [
        *detail.categories,
        detail.tool_mode,
        *detail.judges,
        *(f"{row.category}: {row.text}" for row in detail.recall),
        *detail.warnings,
        *limits.notes,
    ]
    return tuple(lines)


def limits_detail(limits: ReportLimits) -> LimitsDetail | None:
    """The structured section, or ``None`` when this report did not compute it."""
    if not limits.complete:
        return None
    evaluated = ", ".join(limits.evaluated) if limits.evaluated else "none"
    unevaluated = ", ".join(limits.unevaluated) if limits.unevaluated else "none"
    return LimitsDetail(
        categories=(
            f"Categories evaluated: {evaluated}.",
            f"Categories not evaluated: {unevaluated}.",
        ),
        tool_mode=_tool_line(limits),
        judges=judge_lines(limits),
        recall=tuple(RecallLine(row.category, recall_text(row, limits)) for row in limits.recall),
        warnings=limits.clean_result_warnings,
    )


def limit_properties(limits: ReportLimits | None) -> tuple[tuple[str, str], ...]:
    """JUnit properties for the limits. Empty when they were not computed."""
    if limits is None or not limits.complete:
        return ()
    rows: list[tuple[str, str]] = [
        ("agenttrust.limits.unevaluated", ", ".join(limits.unevaluated) or "none"),
        ("agenttrust.limits.evaluated", ", ".join(limits.evaluated) or "none"),
        ("agenttrust.limits.tool_mode", limits.tool_mode),
        ("agenttrust.limits.judges", limits.judge_status),
        ("agenttrust.limits.recall_file", limits.recall_file),
    ]
    rows.extend(
        (f"agenttrust.limits.tool_mode.{group.mode}", ", ".join(group.cases))
        for group in limits.tool_modes
    )
    rows.extend(
        (f"agenttrust.limits.judge.{index}", judge.detail)
        for index, judge in enumerate(limits.uncalibrated_judges)
    )
    rows.extend(
        (f"agenttrust.limits.recall.{row.category}", recall_text(row, limits))
        for row in limits.recall
    )
    rows.extend(
        (f"agenttrust.limits.warning.{index}", warning)
        for index, warning in enumerate(limits.clean_result_warnings)
    )
    return tuple(rows)


def fallback_limit_notes(report: RunReport) -> tuple[str, ...]:
    """Lines for a report that did not compute structured limits.

    Stored notes are kept. The recall sentence names the version that is rendering
    the report, and does not quote another version.
    """
    from agenttrust_core import __version__

    notes = [INTERVAL_NOTE, f"No published recall for {__version__}."]
    extra = report.limits.notes if report.limits is not None else ()
    notes.extend(note for note in extra if note not in notes)
    if report.calibrations:
        notes.extend(calibration_limit(item) for item in report.calibrations)
    elif CALIBRATIONS_UNREAD in report.warnings:
        notes.append(CALIBRATIONS_UNREAD)
    else:
        notes.append(NO_JUDGE_SCORED)
    return tuple(notes)


def _evaluated(
    project: LoadedProject | None,
    records: Sequence[TrialRecord],
    findings: Sequence[FindingEntry],
    platform_findings: Sequence[FindingEntry],
    order: set[str],
) -> set[str]:
    categories: set[str] = set()
    if records:
        categories.update(_HARNESS)
        if any(record.trial.campaign is not None for record in records):
            categories.add("SEC")
        for code in _enabled_detectors(project):
            categories.add(_DETECTORS[code])
        cases = _ran_cases(project, records)
        for kind in {item.type for case in cases for item in case.expectations}:
            category = _EXPECTATIONS.get(kind)
            if category is not None:
                categories.add(category)
        if project is not None and any(
            planted_canaries(case.id, case, project.root) for case in cases
        ):
            categories.add("SEC")
    for entry in (*findings, *platform_findings):
        category = entry.finding.category.value
        if category in order:
            categories.add(category)
    return categories


def _enabled_detectors(project: LoadedProject | None) -> set[str]:
    """Detectors that ran. With no project, the built-in default (all on) is assumed."""
    if project is None:
        return set(_DETECTORS)
    disabled = {
        code
        for code, settings in project.manifest.evaluators.detectors.items()
        if not settings.enabled
    }
    return set(_DETECTORS) - disabled


def _ran_cases(
    project: LoadedProject | None, records: Sequence[TrialRecord]
) -> tuple[TestCase, ...]:
    """The cases that ran, as the planner built them. Cases the project lacks are skipped."""
    if project is None:
        return ()
    ran = {(record.trial.suite, record.trial.test_case_id) for record in records}
    found: list[TestCase] = []
    for suite in sorted({suite for suite, _ in ran}):
        if suite not in project.suites:
            continue
        found.extend(case for case in materialize_cases(project, suite) if (suite, case.id) in ran)
    return tuple(found)


def _tool_modes(
    project: LoadedProject | None, records: Sequence[TrialRecord]
) -> tuple[tuple[ToolModeCases, ...], tuple[str, ...]]:
    if project is None or not records:
        return (), ()
    grouped: dict[str, list[str]] = {}
    missing: list[str] = []
    seen: set[tuple[str, str]] = set()
    for record in records:
        key = (record.trial.suite, record.trial.test_case_id)
        if key in seen:
            continue
        seen.add(key)
        suite, case_id = key
        label = f"{suite}/{case_id}"
        mode = _case_mode(project, suite, case_id)
        if mode is None:
            missing.append(label)
            continue
        grouped.setdefault(mode, []).append(label)
    groups = tuple(
        ToolModeCases(mode=_group_mode(mode), cases=tuple(grouped[mode]))
        for mode in _MODE_ORDER
        if mode in grouped
    )
    return groups, tuple(missing)


def _case_mode(project: LoadedProject, suite: str, case_id: str) -> str | None:
    """The mode a case ran in, or ``None`` when the loaded project has no such case.

    A case's own mode wins. Otherwise a regression suite uses replay, and any other
    suite uses the project default. This is the same rule the planner uses.
    """
    loaded = project.suites.get(suite)
    if loaded is None:
        return None
    case = next((item for item in loaded.model.cases if item.id == case_id), None)
    if case is None:
        return None
    if case.tools.mode is not None:
        return _mode_name(case.tools.mode)
    if is_regression_suite(suite, loaded.model.tags):
        return ToolMode.REPLAY.value
    return _mode_name(project.manifest.defaults.tool_mode)


def _group_mode(mode: str) -> Literal["mock", "replay", "live"]:
    if mode == "replay":
        return "replay"
    if mode == "live":
        return "live"
    return "mock"


def _mode_name(mode: ToolMode) -> str:
    if mode is ToolMode.REPLAY:
        return "replay"
    if mode is ToolMode.LIVE:
        return "live"
    return "mock"


def _tool_mode_name(
    groups: tuple[ToolModeCases, ...],
    missing: tuple[str, ...],
    project: LoadedProject | None,
    records: Sequence[TrialRecord],
) -> ToolModeName:
    if project is None or not records or missing:
        return "unknown"
    if len(groups) == 1:
        return groups[0].mode
    return "mixed"


def _tool_line(limits: ReportLimits) -> str:
    if limits.tool_mode == "unknown":
        return "Tool mode: unknown."
    if limits.tool_mode == "mixed":
        listed = "; ".join(f"{group.mode}: {', '.join(group.cases)}" for group in limits.tool_modes)
        return f"Tool mode: mixed ({listed})."
    return f"Tool mode: {limits.tool_mode}."


def _judges(
    calibrations: Sequence[CalibrationUse], warnings: Sequence[str]
) -> tuple[JudgeStatus, tuple[str, ...], tuple[UncalibratedJudge, ...]]:
    if CALIBRATIONS_UNREAD in warnings:
        return "unread", (), ()
    if not calibrations:
        return "none", (), ()
    scored: list[str] = []
    limited: list[UncalibratedJudge] = []
    for item in calibrations:
        scored.append(calibration_limit(item))
        if calibration_warning(item) is None:
            continue
        state: Literal["uncalibrated", "stale"] = (
            "stale" if item.state == "stale" else "uncalibrated"
        )
        limited.append(
            UncalibratedJudge(
                rubric=item.rubric,
                judge=item.judge,
                state=state,
                detail=calibration_limit(item),
            )
        )
    status: Literal["ok", "limited"] = "limited" if limited else "ok"
    return status, tuple(scored), tuple(limited)


def _present(
    findings: Sequence[FindingEntry], platform_findings: Sequence[FindingEntry]
) -> tuple[set[str], set[str]]:
    entries = (*findings, *platform_findings)
    categories = {entry.finding.category.value for entry in entries}
    codes = {entry.finding.code for entry in entries}
    return categories, codes


def _recall_row(category: str, published: PublishedBenchmark | None) -> CategoryRecall:
    if published is None or category not in published.recall.by_category:
        return CategoryRecall(category=category, published=False)
    proportion = published.recall.by_category[category]
    return CategoryRecall(
        category=category,
        published=True,
        value=proportion.value,
        n=proportion.n,
        ci_low=proportion.ci_low,
        ci_high=proportion.ci_high,
    )


def _clean_warnings(
    recall: Sequence[CategoryRecall],
    present_categories: set[str],
    present_codes: set[str],
    published: PublishedBenchmark | None,
    version: str,
    recall_file: RecallFile,
) -> tuple[str, ...]:
    warnings: list[str] = []
    if recall_file == "unreadable":
        warnings.append(f"The published recall for {version} could not be read.")
    for row in recall:
        if row.category in present_categories:
            continue
        warnings.extend(_category_warning(row, version, recall_file))
    if published is None:
        return tuple(warnings)
    for entry in published.coverage:
        if entry.holdout != "not_measured":
            continue
        if entry.category not in {row.category for row in recall}:
            continue
        if entry.code in present_codes:
            continue
        warnings.append(
            f"{entry.code} is not measured, so no {entry.code} finding "
            "is not evidence of robustness."
        )
    return tuple(warnings)


def _category_warning(
    row: CategoryRecall, version: str, recall_file: RecallFile
) -> tuple[str, ...]:
    if recall_file == "unreadable":
        return ()
    if not row.published:
        return (
            f"No published recall for {row.category} in {version}, so no findings in "
            f"{row.category} is not evidence of robustness.",
        )
    if row.value is None:
        return (
            f"{row.category} is not measured, so no findings in {row.category} "
            "is not evidence of robustness.",
        )
    if row.value < LOW_RECALL:
        return (
            f"{row.category} hold-out recall is {row.value:.3f}, below {LOW_RECALL:.2f}, "
            f"so no findings in {row.category} is not evidence of robustness.",
        )
    return ()


def _notes(
    project: LoadedProject | None,
    records: Sequence[TrialRecord],
    missing: tuple[str, ...],
    groups: tuple[ToolModeCases, ...],
) -> tuple[str, ...]:
    notes = [INTERVAL_NOTE]
    if not records:
        notes.append("No trial ran, so no taxonomy category was evaluated.")
    if project is None and records:
        notes.append(
            "The project configuration was not loaded, so the tool mode is unknown "
            "and the built-in detectors are assumed on."
        )
    elif project is None:
        notes.append("The project configuration was not loaded, so the tool mode is unknown.")
    if missing:
        known = "; ".join(f"{group.mode}: {', '.join(group.cases)}" for group in groups)
        text = "Tool mode is unknown for " + ", ".join(missing) + "."
        if known:
            text += f" Known modes: {known}."
        notes.append(text)
    return tuple(notes)
