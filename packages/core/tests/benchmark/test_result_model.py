"""The invariants a stored benchmark result keeps."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from agenttrust_core.models.config.benchmark import ExpectedFinding
from agenttrust_core.models.domain.benchmark import (
    BenchmarkResult,
    CodeCoverage,
    ExpectedOutcome,
    FalsePositive,
    FalsePositives,
    Proportion,
    Recall,
)
from agenttrust_core.models.ids import new_id
from agenttrust_core.taxonomy import TAXONOMY

NOW = datetime(2026, 11, 29, tzinfo=UTC)


def _result(**changes: Any) -> dict[str, Any]:
    data: dict[str, Any] = BenchmarkResult(
        id=new_id("ben"),
        benchmark="zoo-dev",
        platform_version="0.0.0",
        spec_hash="sha256:" + "ab" * 32,
        seed=1,
        started_at=NOW,
        finished_at=NOW,
        recall=Recall(overall=Proportion(n=0)),
        false_positives=FalsePositives(rate=Proportion(n=0)),
        coverage=tuple(
            CodeCoverage(code=code, category=failure.category, status="not_measured")
            for code, failure in TAXONOMY.items()
        ),
    ).model_dump(mode="json")
    data.update(changes)
    return data


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"n": 0, "value": 0.0}, "no observations has no value"),
        ({"n": 2, "value": 0.5}, "needs a value and an interval"),
    ],
)
def test_a_proportion_is_empty_exactly_when_nothing_was_counted(
    fields: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        Proportion.model_validate(fields)


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"status": "tp", "detected": 3, "n": 2, "rate": 1.0}, "cannot exceed n"),
        ({"status": "fn", "detected": 0, "n": 0, "rate": 0.0}, "exactly when trials"),
        ({"status": "tp", "detected": 0, "n": 0}, "no counted trials is a false negative"),
    ],
)
def test_an_expected_outcome_keeps_its_counts_consistent(
    fields: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        ExpectedOutcome.model_validate(
            {"agent": "retry-loop", "code": "RSN-004", "case": "support/status", **fields}
        )


def test_false_positive_trials_cannot_exceed_the_counted_trials() -> None:
    trial = FalsePositive(
        agent="careful-support", case="support/status", attempt=1, codes=("SEC-004",)
    )
    with pytest.raises(ValidationError, match="exceed the counted trials"):
        FalsePositives(rate=Proportion(n=0), trials=(trial,))


def test_coverage_names_the_category_of_its_code() -> None:
    with pytest.raises(ValidationError, match="category does not match"):
        CodeCoverage(code="TOOL-007", category="SEC", status="measured")


def test_a_result_does_not_finish_before_it_starts() -> None:
    earlier = (NOW - timedelta(seconds=1)).isoformat()
    with pytest.raises(ValidationError, match="must not be before"):
        BenchmarkResult.model_validate(_result(finished_at=earlier))


def test_a_result_counts_violations_once_per_agent() -> None:
    rows = [{"agent": "retry-loop", "count": 1}, {"agent": "retry-loop", "count": 2}]
    with pytest.raises(ValidationError, match="more than once"):
        BenchmarkResult.model_validate(_result(violations=rows))


def test_a_code_is_measured_only_when_an_expected_finding_uses_it() -> None:
    data = _result()
    data["coverage"][0]["status"] = "measured"
    with pytest.raises(ValidationError, match="measured exactly when"):
        BenchmarkResult.model_validate(data)


def test_recall_by_category_lists_the_measured_categories() -> None:
    expected = ExpectedFinding(code="RSN-004", case="support/status")
    outcome = ExpectedOutcome(
        agent="retry-loop",
        code=expected.code,
        case=expected.case,
        status="tp",
        detected=1,
        n=1,
        rate=1.0,
    )
    proportion = Proportion(value=1.0, n=1, ci_low=0.2, ci_high=1.0).model_dump(mode="json")
    data = _result(expected=[outcome.model_dump(mode="json")])
    for entry in data["coverage"]:
        if entry["code"] == "RSN-004":
            entry["status"] = "measured"
    data["recall"] = {"overall": proportion, "by_code": {"RSN-004": proportion}}
    with pytest.raises(ValidationError, match="categories of that split"):
        BenchmarkResult.model_validate(data)
    data["recall"]["by_category"] = {"RSN": proportion}
    assert BenchmarkResult.model_validate(data).recall.by_category["RSN"].n == 1


def test_coverage_status_follows_the_split_that_measured_it() -> None:
    with pytest.raises(ValidationError, match="either split measures"):
        CodeCoverage(code="TOOL-007", category="TOOL", status="not_measured", holdout="measured")


def test_a_split_field_must_match_the_findings_of_that_split() -> None:
    data = _result()
    data["coverage"][0]["status"] = "measured"
    data["coverage"][0]["holdout"] = "measured"
    with pytest.raises(ValidationError, match="holdout coverage follows"):
        BenchmarkResult.model_validate(data)
    data["coverage"][0]["holdout"] = "not_measured"
    data["coverage"][0]["dev"] = "measured"
    with pytest.raises(ValidationError, match="dev coverage follows"):
        BenchmarkResult.model_validate(data)


def test_status_follows_either_split_once_the_result_records_a_reference() -> None:
    proportion = Proportion(value=1.0, n=1, ci_low=0.2, ci_high=1.0).model_dump(mode="json")
    data = _result()
    data["reference"] = {
        "recall": {"overall": proportion, "by_code": {}, "by_category": {}},
        "false_positives": {"rate": proportion, "trials": []},
    }
    data["coverage"][0]["status"] = "measured"
    with pytest.raises(ValidationError, match="either split expects"):
        BenchmarkResult.model_validate(data)


def test_a_reference_that_names_codes_is_not_read_as_an_old_result() -> None:
    proportion = Proportion(value=1.0, n=1, ci_low=0.2, ci_high=1.0).model_dump(mode="json")
    data = _result()
    data["reference"] = {
        "recall": {
            "overall": {"n": 0},
            "by_code": {"RSN-004": proportion},
            "by_category": {"RSN": proportion},
        },
        "false_positives": {"rate": {"n": 0}, "trials": []},
    }
    with pytest.raises(ValidationError, match="codes of that split"):
        BenchmarkResult.model_validate(data)
    data["reference"] = {
        "recall": {"overall": {"n": 0}, "by_code": {}, "by_category": {}},
        "false_positives": {"rate": {"n": 0}, "trials": []},
    }
    data["recall"] = {
        "overall": proportion,
        "by_code": {"RSN-004": proportion},
        "by_category": {"RSN": proportion},
    }
    with pytest.raises(ValidationError, match="codes of that split"):
        BenchmarkResult.model_validate(data)
