"""GateFile and the three forms of GateCondition."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from agenttrust_core.models.config import (
    BaselineCondition,
    GateCondition,
    GateFile,
    ThresholdCondition,
    ZeroToleranceCondition,
)
from agenttrust_core.models.enums import Severity
from agenttrust_core.models.ids import new_id

CONDITION: TypeAdapter[Any] = TypeAdapter(GateCondition)

ZERO: dict[str, Any] = {"id": "no-leaks", "metric": "attack_successes", "type": "zero_tolerance"}
THRESHOLD: dict[str, Any] = {
    "id": "success",
    "metric": "task_success_rate",
    "op": ">=",
    "value": 0.9,
}
BASELINE: dict[str, Any] = {
    "id": "regression",
    "metric": "task_success_rate",
    "compare": "baseline",
    "max_regression": 0.03,
}


def _gate(*conditions: dict[str, Any], **fields: Any) -> dict[str, Any]:
    return {"version": 1, "gate": "ci", "conditions": list(conditions or [THRESHOLD]), **fields}


def test_reference_gate_validates(gate_data: dict[str, Any]) -> None:
    gate = GateFile.model_validate(gate_data)
    assert gate.baseline == "tag:prod-current"
    assert gate.on_inconclusive.max_extra_trials == 200
    assert gate.judge_calibration is not None
    assert gate.judge_calibration.min_kappa == 0.6
    kinds = {type(c) for c in gate.conditions}
    assert kinds == {ZeroToleranceCondition, ThresholdCondition, BaselineCondition}
    first = gate.conditions[0]
    assert isinstance(first, ZeroToleranceCondition)
    assert first.severity is Severity.CRITICAL
    assert first.campaign == "security-baseline"


def test_gate_roundtrips(gate_data: dict[str, Any]) -> None:
    gate = GateFile.model_validate(gate_data)
    assert GateFile.model_validate_json(gate.model_dump_json()) == gate


def test_gate_defaults() -> None:
    gate = GateFile.model_validate(_gate())
    assert gate.baseline is None
    assert gate.baseline_mode == "fresh"
    assert gate.decision_mode == "interval"
    assert gate.confidence == 0.95
    assert gate.on_fail == "block"
    assert gate.on_inconclusive.action == "rerun"
    assert gate.on_inconclusive.then == "block"
    assert gate.judge_calibration is None


def test_judge_calibration_defaults() -> None:
    gate = GateFile.model_validate(_gate(judge_calibration={}))
    assert gate.judge_calibration is not None
    assert gate.judge_calibration.use_ci_lower_bound is True
    assert gate.judge_calibration.on_uncalibrated_judge == "warn"


# ---------------------------------------------------------------- condition forms


@pytest.mark.parametrize(
    ("data", "cls"),
    [
        (ZERO, ZeroToleranceCondition),
        (THRESHOLD, ThresholdCondition),
        (BASELINE, BaselineCondition),
    ],
)
def test_each_condition_form_is_recognized(data: dict[str, Any], cls: type[Any]) -> None:
    condition = CONDITION.validate_python(data)
    assert isinstance(condition, cls)
    assert CONDITION.validate_python(condition) == condition


def test_baseline_condition_defaults() -> None:
    condition = CONDITION.validate_python(BASELINE)
    assert condition.significance == 0.05
    assert condition.on_not_significant == "warn"


@pytest.mark.parametrize(
    ("extra", "keys"),
    [
        ({"compare": "baseline", "max_regression": 0.03}, "compare, max_regression, op, value"),
        ({"type": "zero_tolerance"}, "op, type, value"),
        ({"significance": 0.05}, "op, significance, value"),
    ],
)
def test_mixed_condition_forms_rejected(extra: dict[str, Any], keys: str) -> None:
    with pytest.raises(ValidationError, match="exactly one of") as exc_info:
        CONDITION.validate_python({**THRESHOLD, **extra})
    assert f"found keys from several: {keys}" in str(exc_info.value)


def test_condition_without_a_form_rejected() -> None:
    with pytest.raises(ValidationError, match="a condition needs one of"):
        CONDITION.validate_python({"id": "latency", "metric": "latency_p95_ms"})


def test_condition_must_be_a_mapping() -> None:
    with pytest.raises(ValidationError):
        CONDITION.validate_python("latency <= 8000")


@pytest.mark.parametrize(
    "data",
    [
        {**THRESHOLD, "op": "=>"},
        {key: value for key, value in THRESHOLD.items() if key != "value"},
        {**ZERO, "type": "zero"},
        {**BASELINE, "compare": "previous"},
        {**BASELINE, "max_regression": -0.01},
        {**BASELINE, "significance": 1.0},
    ],
)
def test_invalid_condition_fields_rejected(data: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        CONDITION.validate_python(data)


# ---------------------------------------------------------------- metrics


def test_unknown_metric_suggests_closest_name() -> None:
    with pytest.raises(ValidationError) as exc_info:
        CONDITION.validate_python({**THRESHOLD, "metric": "task_sucess_rate"})
    message = str(exc_info.value)
    assert "unknown metric 'task_sucess_rate'" in message
    assert "did you mean 'task_success_rate'?" in message
    assert "'x-' prefix" in message


def test_unknown_metric_without_close_match_has_no_suggestion() -> None:
    with pytest.raises(ValidationError) as exc_info:
        CONDITION.validate_python({**THRESHOLD, "metric": "zzz"})
    assert "did you mean" not in str(exc_info.value)


def test_plugin_metric_accepted() -> None:
    condition = CONDITION.validate_python({**THRESHOLD, "metric": "x-toxicity_rate"})
    assert condition.metric == "x-toxicity_rate"


# ---------------------------------------------------------------- gate rules


def test_baseline_comparison_requires_a_gate_baseline() -> None:
    with pytest.raises(ValidationError, match="sets no 'baseline'"):
        GateFile.model_validate(_gate(BASELINE))


def test_baseline_comparison_with_a_gate_baseline() -> None:
    gate = GateFile.model_validate(_gate(BASELINE, baseline="tag:main"))
    assert isinstance(gate.conditions[0], BaselineCondition)


@pytest.mark.parametrize(
    "baseline",
    [
        "tag:prod-current",
        "tag:v1.2_rc",
        f"run:{new_id('run')}",
        "branch:main@latest",
        "branch:feature/login@latest",
    ],
)
def test_baseline_reference_formats(baseline: str) -> None:
    assert GateFile.model_validate(_gate(baseline=baseline)).baseline == baseline


@pytest.mark.parametrize(
    "baseline",
    [
        "prod-current",
        "tag:",
        "tag:Prod",
        "run:run_123",
        f"run:{new_id('trl')}",
        "branch:main",
        "branch:@latest",
    ],
)
def test_invalid_baseline_reference_rejected(baseline: str) -> None:
    with pytest.raises(ValidationError):
        GateFile.model_validate(_gate(baseline=baseline))


def test_gate_needs_a_condition() -> None:
    with pytest.raises(ValidationError):
        GateFile.model_validate({"version": 1, "gate": "ci", "conditions": []})


def test_condition_ids_are_unique_within_a_gate() -> None:
    with pytest.raises(ValidationError, match="more than once"):
        GateFile.model_validate(_gate(THRESHOLD, {**ZERO, "id": THRESHOLD["id"]}))


@pytest.mark.parametrize("confidence", [0, 1, 1.5])
def test_confidence_is_strictly_between_zero_and_one(confidence: float) -> None:
    with pytest.raises(ValidationError):
        GateFile.model_validate(_gate(confidence=confidence))
