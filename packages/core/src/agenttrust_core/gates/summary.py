"""Text, Markdown and JUnit for a gate decision.

The three outputs carry states, numbers, thresholds, ids and security finding
codes. They never carry a trial's input, output, rationale, evidence or error.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from agenttrust_core.gates.rules import format_number
from agenttrust_core.models.domain import CalibrationUse, ConditionResult, GateDecision
from agenttrust_core.models.enums import ConditionOutcome, GateResult
from agenttrust_core.reporting.calibration_status import changed_phrase
from agenttrust_core.reporting.junit import xml_safe

__all__ = ["render_gate_junit", "render_summary", "render_text"]


def render_text(decision: GateDecision) -> str:
    """One line per condition, then the result and whether it blocks."""
    lines = [_condition_line(condition) for condition in decision.conditions]
    blocked = "yes" if decision.blocked else "no"
    lines.append(f"result {decision.result.value} blocked {blocked}")
    lines.append(f"Decision signature is {decision.signature_status}.")
    if decision.extension_run_id is not None:
        lines.append(
            f"extension {decision.extension_run_id} "
            f"trials {decision.extra_trials} cost {decision.extra_cost_usd}"
        )
    if decision.quarantine_exclusions:
        lines.append(_quarantine_line(decision))
    lines.extend(_calibration_line(item) for item in decision.calibrations)
    return "\n".join(lines) + "\n"


def render_summary(decision: GateDecision, *, report_url: str | None = None) -> str:
    """Markdown for a pull request: title, conditions, warnings, ids and the report link.

    Skipped conditions come first. ``report_url`` is copied as given.
    """
    blocking = "blocks" if decision.blocked else "does not block"
    lines = [
        f"# {decision.gate_id}: {decision.result.value} ({blocking})",
        "",
        "| condition | state | observed | ci | expected |",
        "| --- | --- | --- | --- | --- |",
    ]
    ordered = sorted(decision.conditions, key=_skipped_first)
    lines.extend(_row(condition) for condition in ordered)
    lines.append("")
    if decision.warnings:
        lines.append("Warnings:")
        lines.extend(f"- {_single_line(warning)}" for warning in decision.warnings)
        lines.append("")
    if decision.calibrations:
        lines.append("Calibration:")
        lines.extend(f"- {_calibration_line(item)}" for item in decision.calibrations)
        lines.append("")
    if decision.findings:
        lines.append("Findings:")
        lines.extend(
            f"- {item.code} {item.severity.value} {item.count}" for item in decision.findings
        )
        lines.append("")
    if decision.platform_findings:
        lines.append("Platform findings:")
        lines.extend(
            f"- {item.code} {item.severity.value} {item.count}"
            for item in decision.platform_findings
        )
        lines.append("")
    lines.append(f"Run: `{decision.run_id}`")
    lines.append(f"Decision signature is {decision.signature_status}.")
    if decision.extension_run_id is not None:
        lines.append(
            f"Extension: `{decision.extension_run_id}` "
            f"({decision.extra_trials} trials, {decision.extra_cost_usd} USD)"
        )
    if decision.experiment_id is not None:
        lines.append(f"Experiment: `{decision.experiment_id}`")
    if report_url is not None:
        lines.append(f"Report: {report_url}")
    lines.append("")
    return "\n".join(lines)


def render_gate_junit(decision: GateDecision) -> str:
    """One ``testsuite`` for the gate and one ``testcase`` per condition.

    ``fail`` is a failure. ``inconclusive`` is a failure when that outcome is what
    blocks the gate, and a skip otherwise. ``warn`` and ``skipped`` are skips.
    """
    suite = ET.Element("testsuite", name=xml_safe(decision.gate_id))
    properties = ET.SubElement(suite, "properties")
    ET.SubElement(properties, "property", name="signature", value=decision.signature_status)
    failures = 0
    skipped = 0
    inconclusive_blocks = decision.blocked and decision.result is GateResult.INCONCLUSIVE
    for condition in decision.conditions:
        case = ET.SubElement(
            suite,
            "testcase",
            name=xml_safe(condition.id),
            classname=xml_safe(decision.gate_id),
        )
        if condition.outcome is ConditionOutcome.FAIL or (
            condition.outcome is ConditionOutcome.INCONCLUSIVE and inconclusive_blocks
        ):
            failures += 1
            _failure(case, condition)
        elif condition.outcome in (
            ConditionOutcome.SKIPPED,
            ConditionOutcome.WARN,
            ConditionOutcome.INCONCLUSIVE,
        ):
            skipped += 1
            message = condition.reason or condition.outcome.value
            ET.SubElement(case, "skipped", message=xml_safe(message))
    if decision.quarantine_exclusions:
        details = [_quarantine_line(decision)]
        details.extend(
            f"{condition.id}: {_exclusion_count(condition)}"
            for condition in decision.conditions
            if condition.quarantined_cases_excluded
        )
        ET.SubElement(suite, "system-out").text = xml_safe("\n".join(details))
    suite.set("tests", str(len(decision.conditions)))
    suite.set("failures", str(failures))
    suite.set("errors", "0")
    suite.set("skipped", str(skipped))
    ET.indent(suite)
    xml = ET.tostring(suite, encoding="unicode", xml_declaration=True)
    return xml if xml.endswith("\n") else xml + "\n"


def _condition_line(condition: ConditionResult) -> str:
    line = (
        f"{condition.id} {condition.outcome.value} "
        f"observed {_number(condition.observed)} ci {_interval(condition)} "
        f"expected {condition.expected}"
    )
    if condition.quarantined_cases_excluded:
        line = f"{line} ({_exclusion_count(condition)})"
    if condition.reason:
        return f"{line} {condition.reason}"
    return line


def _row(condition: ConditionResult) -> str:
    label = condition.id
    if condition.quarantined_cases_excluded:
        label = f"{label} ({_exclusion_count(condition)})"
    cells = (
        _cell(label),
        condition.outcome.value,
        _number(condition.observed),
        _interval(condition),
        _cell(condition.expected),
    )
    return "| " + " | ".join(cells) + " |"


def _failure(case: ET.Element, condition: ConditionResult) -> None:
    observed = _number(condition.observed)
    message = xml_safe(f"expected {condition.expected}, observed {observed}")
    failure = ET.SubElement(case, "failure", type=condition.outcome.value, message=message)
    failure.text = xml_safe(condition.reason or message)


def _quarantine_line(decision: GateDecision) -> str:
    return "Quarantine exclusions: " + ", ".join(
        f"{case.suite}/{case.case_id}" for case in decision.quarantine_exclusions
    )


def _exclusion_count(condition: ConditionResult) -> str:
    return f"{condition.quarantined_cases_excluded} quarantined case(s) excluded"


def _skipped_first(condition: ConditionResult) -> int:
    return 0 if condition.outcome is ConditionOutcome.SKIPPED else 1


def _number(value: float | None) -> str:
    if value is None:
        return "-"
    return format_number(value)


def _interval(condition: ConditionResult) -> str:
    if condition.ci_low is None or condition.ci_high is None:
        return "-"
    return f"{format_number(condition.ci_low)}..{format_number(condition.ci_high)}"


def _cell(value: str) -> str:
    return _single_line(value).replace("|", "\\|")


def _single_line(value: str) -> str:
    return " ".join(value.split())


def _calibration_line(item: CalibrationUse) -> str:
    kappa = "-" if item.kappa is None else format_number(item.kappa)
    detail = _calibration_detail(item)
    line = f"{item.rubric} {item.state}{detail} kappa {kappa}"
    if item.ci_low is not None and item.ci_high is not None:
        low = format_number(item.ci_low)
        high = format_number(item.ci_high)
        line = f"{line} (95% CI {low} to {high})"
    if item.condition_id:
        line = f"{item.condition_id} rests on an LLM judge: {line}"
    return _single_line(line)


def _calibration_detail(item: CalibrationUse) -> str:
    if item.state == "stale":
        phrase = changed_phrase(item.changed)
        return f" ({phrase})" if phrase else ""
    if item.state == "uncalibrated" and item.reason:
        return f" ({item.reason})"
    if item.state == "uncalibrated" and item.calibration_id is None:
        return " (no calibration)"
    return ""
