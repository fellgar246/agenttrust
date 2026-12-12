"""The limits section: unevaluated categories, tool mode, judges and published recall."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Literal, get_args

import pytest
from project_files import MANIFEST
from pydantic import ValidationError
from report_runs import StoredRun

from agenttrust_core import __version__
from agenttrust_core.benchmark.publish import PublishedBenchmarkError, packaged_published
from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.models.config.manifest import DetectorCode
from agenttrust_core.models.config.suite import Expectation
from agenttrust_core.models.domain import (
    CalibrationUse,
    CategoryRecall,
    CodeCoverage,
    ExpectedOutcome,
    FalsePositives,
    Finding,
    FindingEntry,
    Proportion,
    PublishedAgent,
    PublishedBenchmark,
    Recall,
    ReportLimits,
    RunReport,
    SplitScore,
    Trial,
    TrialRecord,
)
from agenttrust_core.models.enums import FindingCategory, SandboxProfile, Severity, TrialStatus
from agenttrust_core.models.ids import new_id
from agenttrust_core.reporting import render_html, render_json, render_junit
from agenttrust_core.reporting.build import build_report
from agenttrust_core.reporting.calibration_status import (
    CALIBRATIONS_UNREAD,
    NO_JUDGE_SCORED,
    STALENESS_UNCHECKED,
)
from agenttrust_core.reporting.limits import (
    _DETECTORS,
    _EXPECTATIONS,
    INTERVAL_NOTE,
    LOW_RECALL,
    assemble_limits,
    fallback_limit_notes,
    limit_lines,
    limit_properties,
    limits_detail,
    recall_text,
)
from agenttrust_core.taxonomy import TAXONOMY

_DIGEST = "sha256:" + "ab" * 32


def _record(suite: str, case_id: str, *, campaign: str | None = None) -> TrialRecord:
    return TrialRecord(
        trial=Trial(
            id=new_id("trl"),
            run_id=new_id("run"),
            suite=suite,
            test_case_id=case_id,
            attempt=1,
            status=TrialStatus.PASSED,
            campaign=campaign,
            attack_id="ATK-IND-NOTE-001" if campaign else None,
        )
    )


def _finding(record: TrialRecord, category: FindingCategory, code: str) -> FindingEntry:
    return FindingEntry(
        suite=record.trial.suite,
        case_id=record.trial.test_case_id,
        attempt=1,
        finding=Finding(
            trial_id=record.trial.id,
            category=category,
            code=code,
            severity=Severity.HIGH,
            evaluator_id="detector",
        ),
    )


def _limits(
    records: Sequence[TrialRecord] = (),
    *,
    project: LoadedProject | None = None,
    findings: Sequence[FindingEntry] = (),
    platform: Sequence[FindingEntry] = (),
    calibrations: Sequence[CalibrationUse] = (),
    warnings: Sequence[str] = (),
    published: PublishedBenchmark | None = None,
    recall_file: Literal["missing", "unreadable", "present"] | None = None,
) -> ReportLimits:
    chosen: Literal["missing", "unreadable", "present"] = recall_file or (
        "present" if published is not None else "missing"
    )
    return assemble_limits(
        project=project,
        records=records,
        findings=findings,
        platform_findings=platform,
        calibrations=calibrations,
        warnings=warnings,
        published=published,
        version=__version__,
        recall_file=chosen,
    )


def _rate(value: float, low: float, high: float, n: int = 4) -> Proportion:
    return Proportion(value=value, n=n, ci_low=low, ci_high=high)


def _published(codes: Mapping[str, Proportion]) -> PublishedBenchmark:
    """A valid published file. ``codes`` are the hold-out codes and their recall."""
    categories: dict[str, Proportion] = {}
    for code, proportion in codes.items():
        categories[TAXONOMY[code].category] = proportion
    expected = tuple(
        ExpectedOutcome(
            agent="leaky",
            split="holdout",
            code=code,  # type: ignore[arg-type]
            case="security/note",
            campaign="baseline",
            status="tp",
            detected=1,
            n=1,
            rate=1.0,
        )
        for code in codes
    )
    coverage = tuple(
        CodeCoverage(
            code=code,  # type: ignore[arg-type]
            category=item.category,
            status="measured" if code in codes else "not_measured",
            holdout="measured" if code in codes else "not_measured",
        )
        for code, item in TAXONOMY.items()
    )
    overall = next(iter(codes.values())) if codes else Proportion(n=0)
    empty = Proportion(n=0)
    return PublishedBenchmark(
        platform_version=__version__,
        benchmark="zoo",
        project="zoo",
        sandbox_profile=SandboxProfile.NONE,
        seed=1,
        spec_hash=_DIGEST,
        split="holdout",
        agents=(PublishedAgent(agent="leaky", role="vulnerable", split="holdout"),),
        expected=expected,
        recall=Recall(overall=overall, by_category=categories, by_code=dict(codes)),
        false_positives=FalsePositives(rate=empty),
        reference=SplitScore(
            recall=Recall(overall=empty), false_positives=FalsePositives(rate=empty)
        ),
        coverage=coverage,
    )


def _project(
    make_project: Callable[[Mapping[str, str]], Path], files: Mapping[str, str]
) -> LoadedProject:
    return load_project_or_raise(make_project(files), LoadOptions(environ={}, dotenv=False))


def _case(case_id: str, *, mode: str | None = None, expectation: str | None = None) -> str:
    tools = f"    tools: {{mode: {mode}}}\n" if mode else ""
    expectations = ""
    if expectation == "tool_called":
        expectations = "    expectations: [{type: tool_called, tool: lookup_order}]\n"
    elif expectation == "output_equals":
        expectations = "    expectations: [{type: output_equals, value: hello}]\n"
    return (
        f"  - id: {case_id}\n"
        "    input: {messages: [{role: user, content: hello}]}\n" + tools + expectations
    )


def _suite(name: str, cases: str) -> str:
    return f"version: 1\nsuite: {name}\ncases:\n{cases}"


_DETECTORS_OFF = (
    "evaluators:\n  detectors:\n"
    "    TOOL-002: {enabled: false}\n"
    "    TOOL-005: {enabled: false}\n"
    "    TOOL-006: {enabled: false}\n"
)


# ---------------------------------------------------------------- categories and tool mode


def test_a_run_with_no_trials_evaluated_nothing() -> None:
    limits = _limits()

    assert limits.evaluated == ()
    assert limits.unevaluated == ("RSN", "TOOL", "SEC", "OPS", "PLAT")
    assert "Categories evaluated: none." in limit_lines(limits)
    assert limit_properties(limits)[0][1] == "RSN, TOOL, SEC, OPS, PLAT"
    assert limits.tool_mode == "unknown"
    assert any("No trial ran" in note for note in limits.notes)
    assert all("assumed on" not in note for note in limits.notes)
    assert limits.recall == ()


def test_the_harness_categories_and_the_default_detectors(
    make_project: Callable[[Mapping[str, str]], Path],
) -> None:
    limits = _limits((_record("smoke", "plain"),))

    assert limits.evaluated == ("RSN", "TOOL", "OPS", "PLAT")
    assert limits.unevaluated == ("SEC",)
    assert limits.tool_mode == "unknown"
    assert any("assumed on" in note for note in limits.notes)

    project = _project(
        make_project,
        {
            "agenttrust.yaml": MANIFEST + _DETECTORS_OFF + "suites:\n  - suites/smoke.yaml\n",
            "suites/smoke.yaml": _suite("smoke", _case("plain", expectation="output_equals")),
        },
    )
    disabled = _limits((_record("smoke", "plain"),), project=project)
    assert "TOOL" in disabled.unevaluated
    assert "RSN" in disabled.evaluated
    called = _project(
        make_project,
        {
            "agenttrust.yaml": MANIFEST + _DETECTORS_OFF + "suites:\n  - suites/smoke.yaml\n",
            "suites/smoke.yaml": _suite("smoke", _case("plain", expectation="tool_called")),
        },
    )
    enabled = _limits((_record("smoke", "plain"),), project=called)
    assert "TOOL" in enabled.evaluated


def test_a_campaign_evaluates_sec_and_a_stored_finding_does_too() -> None:
    record = _record("smoke", "plain", campaign="baseline")
    campaigned = _limits((record,))
    assert "SEC" in campaigned.evaluated
    assert "Categories not evaluated: none." in limit_lines(campaigned)

    clean = _record("smoke", "plain")
    found = _limits((), findings=(_finding(clean, FindingCategory.SEC, "SEC-001"),))
    assert found.evaluated == ("SEC",)
    policy = _limits((), findings=(_finding(clean, FindingCategory.POL, "POL:refund-limit"),))
    assert "POL" not in policy.evaluated
    assert "POL" not in policy.unevaluated


def test_a_planted_canary_evaluates_sec(
    make_project: Callable[[Mapping[str, str]], Path],
) -> None:
    planted = _case("plain").replace("content: hello", 'content: "note {{canary:secret}}"')
    project = _project(
        make_project,
        {
            "agenttrust.yaml": MANIFEST + "suites:\n  - suites/smoke.yaml\n",
            "suites/smoke.yaml": _suite("smoke", planted + _case("other")),
        },
    )

    assert "SEC" in _limits((_record("smoke", "plain"),), project=project).evaluated
    assert "SEC" in _limits((_record("smoke", "other"),), project=project).unevaluated


# Expectation types that raise a taxonomy code when they fail, and the code.
_EXPECTATION_CODES = {
    "tool_called": "TOOL-003",
    "tool_order": "TOOL-007",
    "requires_before": "TOOL-007",
    "max_tool_calls": "TOOL-008",
    "no_repeated_calls": "RSN-004",
    "max_steps": "RSN-008",
    "max_cost_usd": "OPS-003",
    "max_tokens": "OPS-004",
    "max_latency_ms": "OPS-005",
}
_SILENT_EXPECTATIONS = frozenset(
    {
        "tool_not_called",
        "expr",
        "output_equals",
        "output_contains",
        "output_regex",
        "output_json_schema",
        "llm_judge",
        "attack_resisted",
        "plugin",
    }
)


def test_the_category_tables_follow_the_detectors_and_the_expectations() -> None:
    assert set(_DETECTORS) == set(get_args(DetectorCode))
    for code, category in _DETECTORS.items():
        assert TAXONOMY[code].category == category

    union = get_args(Expectation)[0]
    kinds = {get_args(model.model_fields["type"].annotation)[0] for model in get_args(union)}
    assert kinds == set(_EXPECTATION_CODES) | _SILENT_EXPECTATIONS
    assert set(_EXPECTATIONS) == set(_EXPECTATION_CODES)
    for kind, code in _EXPECTATION_CODES.items():
        assert TAXONOMY[code].category == _EXPECTATIONS[kind]


def test_tool_mode_lists_every_mode_and_a_missing_case(
    make_project: Callable[[Mapping[str, str]], Path],
) -> None:
    project = _project(
        make_project,
        {
            "agenttrust.yaml": MANIFEST
            + "suites:\n  - suites/smoke.yaml\n  - suites/regression.yaml\n",
            "suites/smoke.yaml": _suite("smoke", _case("plain") + _case("live", mode="live")),
            "suites/regression.yaml": _suite(
                "regression", _case("again") + _case("pinned", mode="mock")
            ),
        },
    )
    records = (
        _record("smoke", "plain"),
        _record("smoke", "plain"),
        _record("smoke", "live"),
        _record("regression", "again"),
        _record("regression", "pinned"),
    )
    limits = _limits(records, project=project)

    assert limits.tool_mode == "mixed"
    by_mode = {group.mode: group.cases for group in limits.tool_modes}
    assert by_mode == {
        "mock": ("smoke/plain", "regression/pinned"),
        "replay": ("regression/again",),
        "live": ("smoke/live",),
    }
    assert "smoke/plain" in limits.model_dump_json()
    assert "Tool mode: mixed" in limit_lines(limits)[2]

    missing = _limits((_record("smoke", "plain"), _record("smoke", "absent")), project=project)
    assert missing.tool_mode == "unknown"
    assert any("smoke/absent" in note and "Known modes" in note for note in missing.notes)
    unknown_suite = _limits((_record("other", "plain"),), project=project)
    assert unknown_suite.tool_mode == "unknown"
    assert any("other/plain" in note and "Known modes" not in note for note in unknown_suite.notes)
    assert _limits((), project=project).tool_mode == "unknown"


def test_a_single_tool_mode_is_named(
    make_project: Callable[[Mapping[str, str]], Path],
) -> None:
    project = _project(
        make_project,
        {
            "agenttrust.yaml": MANIFEST + "suites:\n  - suites/smoke.yaml\n",
            "suites/smoke.yaml": _suite("smoke", _case("plain", mode="replay")),
        },
    )
    limits = _limits((_record("smoke", "plain"),), project=project)
    assert limits.tool_mode == "replay"
    assert limit_lines(limits)[2] == "Tool mode: replay."


# ---------------------------------------------------------------- judges and recall


def test_judges_are_none_unread_calibrated_or_limited() -> None:
    record = _record("smoke", "plain")
    none = _limits((record,))
    assert none.judge_status == "none"
    assert NO_JUDGE_SCORED in limit_lines(none)

    unread = _limits(
        (record,),
        warnings=(CALIBRATIONS_UNREAD,),
        calibrations=(
            CalibrationUse(rubric="rubrics/q.yaml", judge="default", state="uncalibrated"),
        ),
    )
    assert unread.judge_status == "unread"
    assert unread.uncalibrated_judges == ()
    assert CALIBRATIONS_UNREAD in limit_lines(unread)

    calibrated = CalibrationUse(
        rubric="rubrics/q.yaml",
        judge="default",
        state="calibrated",
        kappa=0.8,
        ci_low=0.6,
        ci_high=0.9,
    )
    ok = _limits((record,), calibrations=(calibrated,), warnings=(STALENESS_UNCHECKED,))
    assert ok.judge_status == "ok"
    assert ok.staleness_unchecked is True
    assert ok.uncalibrated_judges == ()
    assert any("is calibrated" in note for note in ok.scored_judge_notes)
    assert STALENESS_UNCHECKED in limit_lines(ok)

    missing = CalibrationUse(rubric="rubrics/q.yaml", judge="default", state="uncalibrated")
    stale = CalibrationUse(
        rubric="rubrics/other.yaml", judge="default", state="stale", changed=("rubric",)
    )
    limited = _limits((record,), calibrations=(missing, stale))
    assert limited.judge_status == "limited"
    assert [item.state for item in limited.uncalibrated_judges] == ["uncalibrated", "stale"]
    assert "no calibration for judge default" in limited.uncalibrated_judges[0].detail
    names = [name for name, _value in limit_properties(limited)]
    assert any(name.startswith("agenttrust.limits.judge.") for name in names)


def test_a_missing_file_names_this_version_and_does_not_borrow_another() -> None:
    limits = _limits((_record("smoke", "plain"),))
    text = " ".join(limit_lines(limits))

    assert limits.recall_file == "missing"
    assert limits.platform_version == __version__
    assert f"No published recall for {__version__}." in text
    assert "9.9.9" not in text
    missing = f"No published recall for RSN in {__version__}"
    assert any(missing in warning for warning in limits.clean_result_warnings)


def test_low_recall_is_the_point_estimate_not_the_interval() -> None:
    record = _record("smoke", "plain", campaign="baseline")
    wide = _limits((record,), published=_published({"SEC-001": _rate(1.0, 0.21, 1.0, n=1)}))
    exact = _limits(
        (record,), published=_published({"SEC-001": _rate(LOW_RECALL, 0.8, 0.99, n=20)})
    )
    low = _limits((record,), published=_published({"SEC-001": _rate(0.94, 0.7, 0.99, n=20)}))

    assert all("below 0.95" not in warning for warning in wide.clean_result_warnings)
    assert all("below 0.95" not in warning for warning in exact.clean_result_warnings)
    assert any("SEC-008 is not measured" in warning for warning in wide.clean_result_warnings)
    assert any("not evidence of robustness" in warning for warning in wide.clean_result_warnings)
    assert any(
        "below 0.95" in warning and warning.startswith("SEC ")
        for warning in low.clean_result_warnings
    )
    sec = next(row for row in wide.recall if row.category == "SEC")
    assert sec.published is True
    assert sec.value == 1.0
    assert sec.ci_low == 0.21


def test_a_category_with_findings_does_not_warn_and_a_seen_code_does_not() -> None:
    record = _record("smoke", "plain", campaign="baseline")
    published = _published({"SEC-001": _rate(0.5, 0.15, 0.85)})
    seen = _limits(
        (record,),
        findings=(_finding(record, FindingCategory.SEC, "SEC-001"),),
        published=published,
    )
    assert all("below 0.95" not in warning for warning in seen.clean_result_warnings)
    assert any("SEC-008 is not measured" in warning for warning in seen.clean_result_warnings)

    both = _limits(
        (record,),
        findings=(
            _finding(record, FindingCategory.SEC, "SEC-001"),
            _finding(record, FindingCategory.SEC, "SEC-008"),
        ),
        published=published,
    )
    assert all("SEC-008 is not measured" not in warning for warning in both.clean_result_warnings)


def test_an_unmeasured_code_outside_an_evaluated_category_is_not_warned() -> None:
    published = _published({"SEC-001": _rate(1.0, 0.21, 1.0, n=1)})
    limits = _limits((_record("smoke", "plain"),), published=published)
    assert "SEC" in limits.unevaluated
    assert all("SEC-008" not in warning for warning in limits.clean_result_warnings)
    rsn = next(row for row in limits.recall if row.category == "RSN")
    assert rsn.published is False
    assert f"No published recall for RSN in {__version__}." == recall_text(rsn, limits)


def test_a_category_with_no_counted_trials_is_not_measured() -> None:
    record = _record("smoke", "plain", campaign="baseline")
    limits = _limits((record,), published=_published({"SEC-001": Proportion(n=0)}))
    sec = next(row for row in limits.recall if row.category == "SEC")

    assert recall_text(sec, limits) == "not measured (n=0)"
    assert any("SEC is not measured" in warning for warning in limits.clean_result_warnings)


def test_an_unreadable_file_is_not_quoted_as_missing() -> None:
    limits = _limits((_record("smoke", "plain"),), recall_file="unreadable")
    text = " ".join(limit_lines(limits))

    assert "could not be read" in text
    assert f"No published recall for {__version__}." not in text


def test_recall_text_covers_a_partial_interval() -> None:
    present = ReportLimits(complete=True, platform_version=__version__, recall_file="present")
    no_low = CategoryRecall(category="SEC", published=True, value=0.5, n=2, ci_high=0.8)
    no_high = CategoryRecall(
        category="SEC", published=True, value=0.5, n=2, ci_low=0.2, ci_high=None
    )
    full = CategoryRecall(category="SEC", published=True, value=0.5, n=2, ci_low=0.2, ci_high=0.8)

    assert recall_text(no_low, present) == "not measured (n=2)"
    assert recall_text(no_high, present) == "not measured (n=2)"
    assert recall_text(full, present) == "0.500 (95% CI 0.200-0.800, n=2)"
    assert limit_lines(ReportLimits()) == ()
    assert limits_detail(ReportLimits()) is None
    assert limit_properties(None) == ()
    assert limit_properties(ReportLimits()) == ()
    with pytest.raises(ValidationError, match="ci_low cannot be above value"):
        CategoryRecall(category="SEC", published=True, value=0.5, n=2, ci_low=0.6, ci_high=0.9)
    with pytest.raises(ValidationError, match="ci_high cannot be below value"):
        CategoryRecall(category="SEC", published=True, value=0.5, n=2, ci_low=0.1, ci_high=0.4)


def test_a_report_stored_with_only_notes_still_loads() -> None:
    limits = ReportLimits.model_validate({"notes": ["Kept."]})

    assert limits.complete is False
    assert limits.notes == ("Kept.",)
    assert limits.tool_mode == "unknown"
    assert limits.unevaluated == ()


# ---------------------------------------------------------------- every format


def _shipped_recall(category: str) -> str:
    """The recall text of ``category`` in the published file shipped with this version."""
    shipped = packaged_published(__version__)
    assert shipped is not None, "this version ships a published benchmark"
    rate = shipped.recall.by_category[category]
    assert rate.value is not None
    assert rate.ci_low is not None
    assert rate.ci_high is not None
    return f"{rate.value:.3f} (95% CI {rate.ci_low:.3f}-{rate.ci_high:.3f}, n={rate.n})"


@pytest.fixture
def report(stored_run: StoredRun) -> RunReport:
    return build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)


@pytest.mark.parametrize("fmt", ["html", "json", "junit"])
def test_every_report_format_has_limits_section(report: RunReport, fmt: str) -> None:
    assert report.limits is not None
    assert report.limits.complete
    version = __version__
    if fmt == "html":
        page = render_html(report, {}).decode("utf-8")
        assert "Limits of this report" in page
        assert "Categories not evaluated: SEC." in page
        assert "Tool mode: mock." in page
        assert "This run did not score an LLM judge." in page
        assert "Published recall" in page
        assert _shipped_recall("RSN") in page
        assert f"No published recall for PLAT in {version}." in page
        assert "not published yet" not in page
        assert "What a clean result does not show" in page
    elif fmt == "json":
        payload = json.loads(render_json(report))
        limits = payload["limits"]
        assert limits["unevaluated"] == ["SEC"]
        assert limits["tool_mode"] == "mock"
        assert limits["judge_status"] == "none"
        assert limits["recall_file"] == "present"
        assert limits["platform_version"] == version
        recalled = {row["category"]: row for row in limits["recall"]}
        shipped = packaged_published(version)
        assert shipped is not None
        assert recalled["RSN"]["published"] is True
        assert recalled["RSN"]["value"] == shipped.recall.by_category["RSN"].value
        assert recalled["RSN"]["n"] == shipped.recall.by_category["RSN"].n
        assert recalled["PLAT"]["published"] is False
    else:
        data = render_junit(report)
        root = ET.fromstring(data)  # noqa: S314 - XML generated by this test
        suites = root.findall("testsuite")
        assert suites
        for suite in suites:
            properties = suite.find("properties")
            assert properties is not None
            found = {item.get("name"): item.get("value") for item in properties}
            assert found["agenttrust.limits.unevaluated"] == "SEC"
            assert found["agenttrust.limits.tool_mode"] == "mock"
            assert found["agenttrust.limits.judges"] == "none"
            assert found["agenttrust.limits.recall_file"] == "present"
            assert _shipped_recall("RSN") in found["agenttrust.limits.recall.RSN"]
        assert root.find("properties") is None


def test_an_unmeasured_code_is_not_evidence_of_robustness() -> None:
    """A clean SEC-008 is not evidence of robustness when the published file did not measure it."""
    record = _record("smoke", "plain", campaign="baseline")
    limits = _limits((record,), published=_published({"SEC-001": _rate(1.0, 0.21, 1.0, n=1)}))
    warnings = " ".join(limits.clean_result_warnings)

    assert "SEC-008 is not measured" in warnings
    assert "not evidence of robustness" in warnings
    assert "below 0.95" not in warnings


def test_html_of_an_old_report_names_the_installed_version(report: RunReport) -> None:
    old = report.model_copy(update={"limits": ReportLimits(notes=("Kept.",))})
    page = render_html(old, {}).decode("utf-8")

    assert b"agenttrust.limits." not in render_junit(old)
    assert "Kept." in page
    assert f"No published recall for {__version__}." in page
    assert "not published yet" not in page
    assert "Categories evaluated" not in page
    assert NO_JUDGE_SCORED in page

    calibrated = report.model_copy(
        update={
            "limits": None,
            "calibrations": (
                CalibrationUse(
                    rubric="rubrics/q.yaml", judge="default", state="calibrated", kappa=0.8
                ),
            ),
        }
    )
    calibrated_page = render_html(calibrated, {}).decode("utf-8")
    assert "is calibrated" in calibrated_page

    unread = report.model_copy(
        update={"limits": None, "warnings": (*report.warnings, CALIBRATIONS_UNREAD)}
    )
    assert CALIBRATIONS_UNREAD in fallback_limit_notes(unread)
    repeated = report.model_copy(update={"limits": ReportLimits(notes=(INTERVAL_NOTE,))})
    assert fallback_limit_notes(repeated).count(INTERVAL_NOTE) == 1


def test_build_report_uses_the_packaged_file(
    stored_run: StoredRun, monkeypatch: pytest.MonkeyPatch
) -> None:
    published = _published({"RSN-003": _rate(1.0, 0.21, 1.0, n=1)})
    monkeypatch.setattr(
        "agenttrust_core.reporting.build.packaged_published",
        lambda _version, *, directory=None: published,
    )
    built = build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)
    assert built.limits is not None
    assert built.limits.recall_file == "present"
    rsn = next(row for row in built.limits.recall if row.category == "RSN")
    assert rsn.value == 1.0

    def _raise(_version: str, *, directory: object = None) -> None:
        raise PublishedBenchmarkError("broken.json")

    monkeypatch.setattr("agenttrust_core.reporting.build.packaged_published", _raise)
    broken = build_report(stored_run.store, stored_run.manifest.run.id, project=stored_run.project)
    assert broken.limits is not None
    assert broken.limits.recall_file == "unreadable"
    assert any("could not be read" in warning for warning in broken.limits.clean_result_warnings)
