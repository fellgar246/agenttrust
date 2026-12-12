"""``junit.xml``: one test case per trial, for CI test reporters.

Limits are properties of each ``testsuite``. The JUnit schema does not allow
them on the root ``testsuites`` element, so a file with several suites repeats
them.

JUnit output ends up in CI logs and pull request annotations, so it never carries agent
output, tool arguments or prompts: only ids, statuses, expectation types with the
evaluator's reason, finding codes and error types.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from agenttrust_core.models.domain import RunReport, SuiteResult, TrialCounts, TrialResult
from agenttrust_core.models.enums import TrialStatus
from agenttrust_core.reporting.calibration_status import calibration_limit
from agenttrust_core.reporting.limits import limit_properties

__all__ = ["render_junit", "xml_safe"]


def xml_safe(text: str) -> str:
    """``text`` without the characters XML 1.0 cannot represent (most control characters)."""
    return "".join(
        char
        for char in text
        if char in "\t\n\r"
        or 0x20 <= ord(char) <= 0xD7FF
        or 0xE000 <= ord(char) <= 0xFFFD
        or ord(char) >= 0x10000
    )


def _seconds(milliseconds: int | None) -> str:
    return f"{(milliseconds or 0) / 1000:.3f}"


def _set_counts(element: ET.Element, counts: TrialCounts, milliseconds: int) -> None:
    element.set("tests", str(counts.total))
    element.set("failures", str(counts.failed + counts.timeout))
    element.set("errors", str(counts.error))
    element.set("skipped", "0")
    element.set("time", _seconds(milliseconds))


def _evidence(element: ET.Element, trial: TrialResult) -> None:
    """A property per evaluated expectation, and one for the trial when it has a class."""
    if trial.evidence is None and not trial.verdicts:
        return
    properties = ET.SubElement(element, "properties")
    if trial.evidence is not None:
        ET.SubElement(properties, "property", name="evidence", value=trial.evidence)
    for verdict in trial.verdicts:
        ET.SubElement(
            properties,
            "property",
            name=f"expectation.{verdict.index}.evidence",
            value=verdict.kind or "unknown",
        )


def _failure_text(trial: TrialResult) -> str:
    lines = [f"the agent raised {trial.error.type}"] if trial.error is not None else []
    lines += [
        f"expectation {failure.index} ({failure.type})"
        + (f": {failure.reason}" if failure.reason else "")
        for failure in trial.failed_expectations
    ]
    if trial.finding_codes:
        lines.append("findings: " + ", ".join(trial.finding_codes))
    return xml_safe("\n".join(lines))


def _testcase(suite: str, case: str, repeat: int, trial: TrialResult) -> ET.Element:
    element = ET.Element(
        "testcase",
        name=xml_safe(f"{case} [{trial.attempt}/{repeat}]"),
        classname=xml_safe(suite),
        time=_seconds(trial.latency_ms),
    )
    _evidence(element, trial)
    if trial.status is TrialStatus.FAILED:
        failed = len(trial.failed_expectations)
        if trial.error is not None:  # the root cause, before the expectations it broke
            message = f"the agent raised {xml_safe(trial.error.type)}"
        else:
            message = f"{failed} expectation(s) failed"
        failure = ET.SubElement(element, "failure", type="failed", message=message)
        failure.text = _failure_text(trial)
    elif trial.status is TrialStatus.TIMEOUT:
        ET.SubElement(element, "failure", type="timeout", message="the trial timed out (OPS-001)")
    elif trial.status is TrialStatus.ERROR:
        error_type = xml_safe(trial.error.type) if trial.error else "error"
        ET.SubElement(
            element, "error", type=error_type, message=f"the platform failed ({error_type})"
        )
    return element


def _testsuite(report: RunReport, suite: SuiteResult) -> ET.Element:
    element = ET.Element("testsuite", name=xml_safe(suite.label))
    trials = [trial for case in suite.cases for trial in case.trials]
    _set_counts(element, suite.counts, sum(trial.latency_ms or 0 for trial in trials))
    element.set("timestamp", report.run.started_at.strftime("%Y-%m-%dT%H:%M:%S"))
    properties = ET.SubElement(element, "properties")
    for name, value in (
        ("agenttrust.run_id", report.run.id),
        ("agenttrust.agent_version", report.agent.id),
        ("agenttrust.seed", str(report.run.seed)),
    ):
        ET.SubElement(properties, "property", name=name, value=value)
    for index, item in enumerate(report.calibrations):
        ET.SubElement(
            properties,
            "property",
            name=f"agenttrust.calibration.{index}",
            value=xml_safe(calibration_limit(item)),
        )
    for name, value in limit_properties(report.limits):
        ET.SubElement(properties, "property", name=name, value=xml_safe(value))
    for case in suite.cases:
        repeat = max((trial.attempt for trial in case.trials), default=1)
        for trial in case.trials:
            element.append(_testcase(suite.label, case.label, repeat, trial))
    return element


def render_junit(report: RunReport) -> bytes:
    root = ET.Element("testsuites", name="agenttrust")
    total = sum(
        (trial.latency_ms or 0)
        for suite in report.suites
        for case in suite.cases
        for trial in case.trials
    )
    _set_counts(root, report.run.counts, total)
    for suite in report.suites:
        root.append(_testsuite(report, suite))
    ET.indent(root)
    data: bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return data + b"\n"
