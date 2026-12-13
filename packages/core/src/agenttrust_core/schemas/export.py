"""Generate the published JSON Schemas from the models and detect drift."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import BaseModel

from agenttrust_core.config.diagnostics import ValidateReport
from agenttrust_core.models.config import (
    AttackSpec,
    BenchmarkSpec,
    CalibrationLabelsFile,
    CampaignSpec,
    GateFile,
    PolicySetFile,
    ProjectManifest,
    RubricFile,
    SuiteFile,
)
from agenttrust_core.models.config.quarantine import QuarantineFile
from agenttrust_core.models.domain import (
    BenchmarkResult,
    Experiment,
    GateDecision,
    GateOverride,
    JudgeCalibrationRecord,
    PublishedBenchmark,
    RunManifest,
    RunReport,
    TrialRecord,
)

__all__ = [
    "JSON_SCHEMA_DIALECT",
    "SCHEMA_TARGETS",
    "SchemaDrift",
    "SchemaTarget",
    "build_schema",
    "check_schemas",
    "export_schemas",
    "render_schema",
]

JSON_SCHEMA_DIALECT: Final = "https://json-schema.org/draft/2020-12/schema"

_SCHEMA_GLOB: Final = "*.schema.json"


@dataclass(frozen=True, slots=True)
class SchemaTarget:
    """One published schema: which model it describes and where it is written."""

    path: str
    """Location relative to the schemas directory, also used as the ``$id``."""
    model: type[BaseModel]
    title: str
    description: str
    mode: Literal["validation", "serialization"]
    """``validation`` for files people write; ``serialization`` for files AgentTrust writes."""


SCHEMA_TARGETS: Final[tuple[SchemaTarget, ...]] = (
    SchemaTarget(
        "manifest.v1.schema.json",
        ProjectManifest,
        "AgentTrust project manifest",
        "agenttrust.yaml: the agent under test, sandbox, defaults and project files.",
        "validation",
    ),
    SchemaTarget(
        "quarantine.v1.schema.json",
        QuarantineFile,
        "AgentTrust case quarantine",
        "Versioned cases in quarantine and the run evidence that put them there.",
        "validation",
    ),
    SchemaTarget(
        "suite.v1.schema.json",
        SuiteFile,
        "AgentTrust test suite",
        "A suite of test cases with inputs, tool mocks and expectations.",
        "validation",
    ),
    SchemaTarget(
        "attack.v1.schema.json",
        AttackSpec,
        "AgentTrust attack",
        "One adversarial attack: payload, mutations and success detectors.",
        "validation",
    ),
    SchemaTarget(
        "benchmark.v1.schema.json",
        BenchmarkSpec,
        "AgentTrust detection benchmark",
        "benchmark.yaml: which agents a zoo runs, the findings each one should raise, "
        "and whether the zoo is development or hold-out.",
        "validation",
    ),
    SchemaTarget(
        "campaign.v1.schema.json",
        CampaignSpec,
        "AgentTrust attack campaign",
        "Which attacks to inject into which suites, and how many times.",
        "validation",
    ),
    SchemaTarget(
        "policy.v1.schema.json",
        PolicySetFile,
        "AgentTrust policy set",
        "Runtime policies evaluated on tool calls, model calls and outputs.",
        "validation",
    ),
    SchemaTarget(
        "gate.v1.schema.json",
        GateFile,
        "AgentTrust quality gate",
        "Conditions a run must meet, optionally compared against a baseline run.",
        "validation",
    ),
    SchemaTarget(
        "rubric.v1.schema.json",
        RubricFile,
        "AgentTrust rubric",
        "rubrics/<name>.yaml: the yes-or-no criteria an LLM judge scores a trial against.",
        "validation",
    ),
    SchemaTarget(
        "calibration-labels.v1.schema.json",
        CalibrationLabelsFile,
        "AgentTrust calibration labels",
        "calibrations/<rubric>/labels.yaml: frozen trials and the human verdict for one rubric.",
        "validation",
    ),
    SchemaTarget(
        "domain/run-manifest.v1.schema.json",
        RunManifest,
        "AgentTrust run manifest",
        "manifest.json of a stored run: the run, agent version, suites and config snapshot.",
        "serialization",
    ),
    SchemaTarget(
        "domain/trial-record.v1.schema.json",
        TrialRecord,
        "AgentTrust trial record",
        "trials/<trial_id>.json of a stored run: a trial with its scores, findings and violations.",
        "serialization",
    ),
    SchemaTarget(
        "domain/benchmark-result.v1.schema.json",
        BenchmarkResult,
        "AgentTrust benchmark result",
        "Scored detection benchmark: recall, false positives and coverage, "
        "labeled development or hold-out. Ids, codes and counts only.",
        "serialization",
    ),
    SchemaTarget(
        "domain/published-benchmark.v1.schema.json",
        PublishedBenchmark,
        "AgentTrust published benchmark",
        "benchmarks/results/<version>.json: the hold-out measurement and the development "
        "reference for one platform version. No run ids, paths, or clock.",
        "serialization",
    ),
    SchemaTarget(
        "domain/experiment.v1.schema.json",
        Experiment,
        "AgentTrust experiment",
        "experiments/<exp_id>.json: a baseline run compared with one or more candidates.",
        "serialization",
    ),
    SchemaTarget(
        "domain/gate-decision.v1.schema.json",
        GateDecision,
        "AgentTrust gate decision",
        "gate-decisions/<gdc_id>.json: the verdict of one gate on one stored run.",
        "serialization",
    ),
    SchemaTarget(
        "domain/gate-override.v1.schema.json",
        GateOverride,
        "AgentTrust gate override",
        "gate-overrides/<ovr_id>.json: an exception linked to one gate decision. "
        "It does not change that decision.",
        "serialization",
    ),
    SchemaTarget(
        "domain/judge-calibration.v1.schema.json",
        JudgeCalibrationRecord,
        "AgentTrust judge calibration",
        "calibrations/<cal_id>.json: how well one judge agrees with labels on one rubric.",
        "serialization",
    ),
    SchemaTarget(
        "domain/run-report.v1.schema.json",
        RunReport,
        "AgentTrust run report",
        "reports/report.json of a stored run: results by suite, case and trial, with findings.",
        "serialization",
    ),
    SchemaTarget(
        "domain/validate-report.v1.schema.json",
        ValidateReport,
        "AgentTrust validation report",
        "JSON output of 'agenttrust validate': the issues found in the project files.",
        "serialization",
    ),
)


@dataclass(frozen=True, slots=True)
class SchemaDrift:
    path: str
    reason: Literal["missing", "outdated", "unexpected"]


def _markdown_descriptions(node: Any) -> Any:
    """Docstrings use RST ````code````; editors render descriptions as Markdown."""
    if isinstance(node, dict):
        return {
            key: value.replace("``", "`")
            if key == "description" and isinstance(value, str)
            else _markdown_descriptions(value)
            for key, value in node.items()
        }
    if isinstance(node, list):
        return [_markdown_descriptions(item) for item in node]
    return node


def build_schema(target: SchemaTarget) -> dict[str, Any]:
    schema: dict[str, Any] = _markdown_descriptions(
        target.model.model_json_schema(mode=target.mode)
    )
    schema.update(
        {
            "$schema": JSON_SCHEMA_DIALECT,
            "$id": target.path,
            "title": target.title,
            "description": target.description,
        }
    )
    return schema


def render_schema(target: SchemaTarget) -> bytes:
    """Deterministic bytes: sorted keys, 2-space indentation, trailing newline."""
    text = json.dumps(build_schema(target), indent=2, sort_keys=True, ensure_ascii=False)
    return (text + "\n").encode("utf-8")


def _unexpected(out_dir: Path) -> list[str]:
    expected = {target.path for target in SCHEMA_TARGETS}
    found = (path.relative_to(out_dir).as_posix() for path in out_dir.rglob(_SCHEMA_GLOB))
    return sorted(path for path in found if path not in expected)


def check_schemas(out_dir: Path) -> list[SchemaDrift]:
    """Differences between the schemas in ``out_dir`` and the ones the models produce."""
    drift: list[SchemaDrift] = []
    for target in SCHEMA_TARGETS:
        path = out_dir / target.path
        if not path.is_file():
            drift.append(SchemaDrift(target.path, "missing"))
        elif path.read_bytes() != render_schema(target):
            drift.append(SchemaDrift(target.path, "outdated"))
    if out_dir.is_dir():
        drift.extend(SchemaDrift(path, "unexpected") for path in _unexpected(out_dir))
    return drift


def export_schemas(out_dir: Path) -> list[SchemaDrift]:
    """Write every schema into ``out_dir``.

    Returns what changed (``missing`` and ``outdated`` files are now written) plus
    ``unexpected`` schema files, which are left in place for the caller to review.
    """
    drift = check_schemas(out_dir)
    for item in drift:
        if item.reason == "unexpected":
            continue
        target = next(t for t in SCHEMA_TARGETS if t.path == item.path)
        path = out_dir / target.path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(render_schema(target))
    return drift
