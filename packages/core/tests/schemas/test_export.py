"""JSON Schema export, drift detection and consistency with the models."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from factories import benchmark_results, run_manifests, trial_records
from hypothesis import HealthCheck, given, settings
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError as SchemaError
from pydantic import BaseModel
from ruamel.yaml import YAML

from agenttrust_core.models.domain import BenchmarkResult, RunManifest, TrialRecord
from agenttrust_core.schemas import (
    JSON_SCHEMA_DIALECT,
    SCHEMA_TARGETS,
    SchemaDrift,
    build_schema,
    check_schemas,
    export_schemas,
)
from agenttrust_core.schemas.__main__ import main

REPO_ROOT = Path(__file__).resolve().parents[4]
PUBLISHED = REPO_ROOT / "schemas"
REFERENCE = Path(__file__).resolve().parents[1] / "fixtures" / "reference"
TARGETS = {target.path: target for target in SCHEMA_TARGETS}
FILE_TARGETS = [target for target in SCHEMA_TARGETS if target.mode == "validation"]

REFERENCE_EXAMPLES = {
    "agenttrust.yaml": "manifest.v1.schema.json",
    "suite_functional.yaml": "suite.v1.schema.json",
    "attack_doc_exfil.yaml": "attack.v1.schema.json",
    "campaign_security_baseline.yaml": "campaign.v1.schema.json",
    "policy_default.yaml": "policy.v1.schema.json",
    "gate_production.yaml": "gate.v1.schema.json",
    "rubric_refund_quality.yaml": "rubric.v1.schema.json",
    "calibration_labels.yaml": "calibration-labels.v1.schema.json",
}


def _validator(path: str) -> Draft202012Validator:
    return Draft202012Validator(build_schema(TARGETS[path]))


def _reference(name: str) -> Any:
    return YAML(typ="safe").load((REFERENCE / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- published files


def test_schemas_up_to_date() -> None:
    assert check_schemas(PUBLISHED) == [], (
        "run 'python -m agenttrust_core.schemas export' and commit the result"
    )


def test_expected_schema_files() -> None:
    assert sorted(TARGETS) == [
        "attack.v1.schema.json",
        "benchmark.v1.schema.json",
        "calibration-labels.v1.schema.json",
        "campaign.v1.schema.json",
        "domain/benchmark-result.v1.schema.json",
        "domain/experiment.v1.schema.json",
        "domain/gate-decision.v1.schema.json",
        "domain/gate-override.v1.schema.json",
        "domain/judge-calibration.v1.schema.json",
        "domain/published-benchmark.v1.schema.json",
        "domain/run-manifest.v1.schema.json",
        "domain/run-report.v1.schema.json",
        "domain/trial-record.v1.schema.json",
        "domain/validate-report.v1.schema.json",
        "gate.v1.schema.json",
        "manifest.v1.schema.json",
        "policy.v1.schema.json",
        "quarantine.v1.schema.json",
        "rubric.v1.schema.json",
        "suite.v1.schema.json",
    ]


@pytest.mark.parametrize("target", SCHEMA_TARGETS, ids=lambda t: t.path)
def test_schema_is_valid_json_schema(target: Any) -> None:
    schema = build_schema(target)
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == JSON_SCHEMA_DIALECT
    assert schema["$id"] == target.path


@pytest.mark.parametrize("target", FILE_TARGETS, ids=lambda t: t.path)
def test_file_schema_declares_title_description_and_version(target: Any) -> None:
    schema = build_schema(target)
    assert schema["title"].startswith("AgentTrust ")
    assert schema["description"]
    assert schema["properties"]["version"]["const"] == 1
    assert "version" in schema["required"]


def test_descriptions_use_markdown_code() -> None:
    for target in SCHEMA_TARGETS:
        assert "``" not in json.dumps(build_schema(target))


# ---------------------------------------------------------------- export and check


def test_export_writes_every_schema_deterministically(tmp_path: Path) -> None:
    first = export_schemas(tmp_path)
    assert {item.path for item in first} == set(TARGETS)
    assert {item.reason for item in first} == {"missing"}
    snapshot = {path: (tmp_path / path).read_bytes() for path in TARGETS}

    assert export_schemas(tmp_path) == []
    assert {path: (tmp_path / path).read_bytes() for path in TARGETS} == snapshot


def test_rendered_schema_format(tmp_path: Path) -> None:
    export_schemas(tmp_path)
    text = (tmp_path / "gate.v1.schema.json").read_text(encoding="utf-8")
    assert text.endswith("}\n")
    assert text.startswith('{\n  "$defs"')  # sorted keys, two-space indentation
    assert json.loads(text) == build_schema(TARGETS["gate.v1.schema.json"])


def test_check_reports_missing_outdated_and_unexpected(tmp_path: Path) -> None:
    export_schemas(tmp_path)
    (tmp_path / "suite.v1.schema.json").unlink()
    (tmp_path / "gate.v1.schema.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "domain" / "old.v1.schema.json").write_text("{}\n", encoding="utf-8")

    assert check_schemas(tmp_path) == [
        SchemaDrift("suite.v1.schema.json", "missing"),
        SchemaDrift("gate.v1.schema.json", "outdated"),
        SchemaDrift("domain/old.v1.schema.json", "unexpected"),
    ]


def test_check_on_a_missing_directory(tmp_path: Path) -> None:
    drift = check_schemas(tmp_path / "nowhere")
    assert {item.reason for item in drift} == {"missing"}
    assert len(drift) == len(SCHEMA_TARGETS)


def test_export_leaves_unexpected_files_in_place(tmp_path: Path) -> None:
    stale = tmp_path / "legacy.v0.schema.json"
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text("{}\n", encoding="utf-8")
    drift = export_schemas(tmp_path)
    assert SchemaDrift("legacy.v0.schema.json", "unexpected") in drift
    assert stale.exists()


# ---------------------------------------------------------------- command line


def test_cli_check_fails_and_lists_differences(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["export", "--check", "--out", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "missing: manifest.v1.schema.json" in out
    assert "python -m agenttrust_core.schemas export" in out
    assert not any(tmp_path.iterdir())  # --check writes nothing


def test_cli_export_then_check_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "extra.v1.schema.json").write_text("{}\n", encoding="utf-8")
    assert main(["export", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "wrote: domain/trial-record.v1.schema.json" in out
    assert "unexpected: extra.v1.schema.json" in out
    assert f"{len(SCHEMA_TARGETS)} schema(s) updated" in out

    (tmp_path / "extra.v1.schema.json").unlink()
    assert main(["export", "--check", "--out", str(tmp_path)]) == 0
    assert "up to date" in capsys.readouterr().out


def test_cli_requires_a_command() -> None:
    with pytest.raises(SystemExit) as exc_info:
        main([])
    assert exc_info.value.code == 2


# ---------------------------------------------------------------- consistency with the models


@pytest.mark.parametrize(("example", "schema_path"), REFERENCE_EXAMPLES.items())
def test_examples_validate_against_json_schema(example: str, schema_path: str) -> None:
    _validator(schema_path).validate(_reference(example))


@pytest.mark.parametrize(
    ("schema_path", "data"),
    [
        ("manifest.v1.schema.json", {"version": 1, "project": "p", "agnet": {}}),
        ("suite.v1.schema.json", {"version": 2, "suite": "s", "cases": []}),
        (
            "gate.v1.schema.json",
            {
                "version": 1,
                "gate": "ci",
                "conditions": [{"id": "a", "metric": "task_sucess_rate", "op": "<", "value": 1}],
            },
        ),
        (
            "gate.v1.schema.json",
            {
                "version": 1,
                "gate": "ci",
                "conditions": [
                    {"id": "a", "metric": "flaky_rate", "op": "<", "value": 1, "type": "x"}
                ],
            },
        ),
        (
            "policy.v1.schema.json",
            {
                "version": 1,
                "policy_set": "p",
                "policies": [
                    {
                        "id": "a",
                        "severity": "low",
                        "scope": "tool_call",
                        "when": "true",
                        "action": "log",
                        "match": {"tool": []},
                    }
                ],
            },
        ),
    ],
)
def test_invalid_files_rejected_by_json_schema(schema_path: str, data: dict[str, Any]) -> None:
    with pytest.raises(SchemaError):
        _validator(schema_path).validate(data)


def _dumps_validate(schema_path: str, value: BaseModel) -> None:
    _validator(schema_path).validate(value.model_dump(mode="json"))


@settings(max_examples=50, suppress_health_check=[HealthCheck.too_slow])
@given(run_manifests())
def test_stored_run_manifests_match_their_schema(value: RunManifest) -> None:
    _dumps_validate("domain/run-manifest.v1.schema.json", value)


@settings(max_examples=50, suppress_health_check=[HealthCheck.too_slow])
@given(trial_records())
def test_stored_trial_records_match_their_schema(value: TrialRecord) -> None:
    _dumps_validate("domain/trial-record.v1.schema.json", value)


@settings(max_examples=30, suppress_health_check=[HealthCheck.too_slow])
@given(benchmark_results())
def test_benchmark_results_match_their_schema(value: BenchmarkResult) -> None:
    _dumps_validate("domain/benchmark-result.v1.schema.json", value)
