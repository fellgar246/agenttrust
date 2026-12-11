"""The failure-taxonomy catalog and the coverage shape of a benchmark result."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from agenttrust_core.models.config.benchmark import ExpectedFinding
from agenttrust_core.models.domain.benchmark import (
    BenchmarkResult,
    CodeCoverage,
    FalsePositives,
    Proportion,
    Recall,
)
from agenttrust_core.models.enums import FindingCategory
from agenttrust_core.models.ids import new_id
from agenttrust_core.taxonomy import TAXONOMY

_RANGES = (("RSN", 8), ("TOOL", 8), ("SEC", 8), ("OPS", 5), ("PLAT", 1))


def _codes() -> list[str]:
    return [
        f"{category}-{number:03d}" for category, count in _RANGES for number in range(1, count + 1)
    ]


def test_catalog_lists_every_code_in_order() -> None:
    assert list(TAXONOMY) == _codes()


def test_every_code_carries_its_category_and_a_title() -> None:
    categories = {item.value for item in FindingCategory} - {FindingCategory.POL.value}
    for code, failure in TAXONOMY.items():
        assert failure.code == code
        assert failure.category == code.split("-", 1)[0]
        assert failure.category in categories
        assert failure.title


def test_tool_007_title() -> None:
    assert TAXONOMY["TOOL-007"].title == "Order or precondition violated"


def test_policy_codes_are_not_in_the_catalog() -> None:
    assert FindingCategory.POL.value not in {failure.category for failure in TAXONOMY.values()}
    assert not any(code.startswith("POL") for code in TAXONOMY)


def _empty_result() -> BenchmarkResult:
    now = datetime(2026, 11, 29, tzinfo=UTC)
    return BenchmarkResult(
        id=new_id("ben"),
        benchmark="zoo-dev",
        platform_version="0.0.0",
        spec_hash="sha256:" + "ab" * 32,
        seed=1,
        started_at=now,
        finished_at=now,
        recall=Recall(overall=Proportion(n=0)),
        false_positives=FalsePositives(rate=Proportion(n=0)),
        coverage=tuple(
            CodeCoverage(code=code, category=failure.category, status="not_measured")
            for code, failure in TAXONOMY.items()
        ),
    )


def test_an_unmeasured_code_cannot_be_stored_as_zero() -> None:
    result = _empty_result()
    data = result.model_dump(mode="json")
    data["recall"]["by_code"]["SEC-008"] = {"value": 0.0, "n": 1, "ci_low": 0.0, "ci_high": 0.0}
    with pytest.raises(ValidationError, match="codes of that split"):
        BenchmarkResult.model_validate(data)


def test_coverage_must_list_the_whole_catalog() -> None:
    result = _empty_result()
    data = result.model_dump(mode="json")
    data["coverage"] = data["coverage"][1:]
    with pytest.raises(ValidationError, match="every taxonomy code"):
        BenchmarkResult.model_validate(data)


def test_a_code_far_from_any_other_has_no_suggestion() -> None:
    with pytest.raises(ValidationError) as caught:
        ExpectedFinding(code="QQQQQQ", case="support/status")
    message = str(caught.value)
    assert "finding code 'QQQQQQ' is not in the taxonomy" in message
    assert "did you mean" not in message
