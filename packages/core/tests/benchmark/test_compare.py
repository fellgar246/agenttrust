"""Pairing a benchmark result with a published file."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import pytest

from agenttrust_core.benchmark.compare import (
    DROP_ALPHA,
    ComparisonError,
    baseline_published,
    compare_benchmark,
)
from agenttrust_core.benchmark.publish import PublishedBenchmarkError, to_published
from agenttrust_core.models.domain.benchmark import (
    BenchmarkResult,
    CodeCoverage,
    ExpectedOutcome,
    FalsePositive,
    FalsePositives,
    Proportion,
    Recall,
    SplitScore,
)
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.ids import new_id
from agenttrust_core.stats import mcnemar_exact
from agenttrust_core.taxonomy import TAXONOMY

_DIGEST = "sha256:" + "ab" * 32
_OTHER = "sha256:" + "cd" * 32
_WHEN = datetime(2026, 12, 11, tzinfo=UTC)


def _proportion(n: int) -> Proportion:
    if n == 0:
        return Proportion(n=0)
    return Proportion(value=1.0, n=n, ci_low=0.2, ci_high=1.0)


def _outcome(
    agent: str,
    code: str,
    split: Literal["dev", "holdout"],
    *,
    status: Literal["tp", "fn"] = "tp",
    case: str = "support/refund",
    campaign: str | None = None,
    tool: str | None = None,
) -> ExpectedOutcome:
    return ExpectedOutcome(
        agent=agent,
        split=split,
        code=code,  # type: ignore[arg-type]
        case=case,
        campaign=campaign,
        tool=tool,
        status=status,
        detected=3 if status == "tp" else 0,
        n=3,
        rate=1.0 if status == "tp" else 0.0,
    )


def _coverage(holdout: set[str], dev: set[str]) -> tuple[CodeCoverage, ...]:
    return tuple(
        CodeCoverage(
            code=code,  # type: ignore[arg-type]
            category=item.category,
            status="measured" if code in holdout or code in dev else "not_measured",
            holdout="measured" if code in holdout else "not_measured",
            dev="measured" if code in dev else "not_measured",
        )
        for code, item in TAXONOMY.items()
    )


def _recall(codes: set[str]) -> Recall:
    categories = list(dict.fromkeys(TAXONOMY[code].category for code in TAXONOMY if code in codes))
    return Recall(
        overall=_proportion(len(codes)),
        by_category={category: _proportion(1) for category in categories},
        by_code={code: _proportion(1) for code in codes},
    )


def _positives(agent: str, case: str) -> FalsePositives:
    return FalsePositives(
        rate=_proportion(1),
        trials=(FalsePositive(agent=agent, case=case, attempt=1, codes=("SEC-001",)),),
    )


def _result(
    rows: tuple[ExpectedOutcome, ...],
    *,
    spec_hash: str = _DIGEST,
    holdout_fp: FalsePositives | None = None,
    dev_fp: FalsePositives | None = None,
) -> BenchmarkResult:
    holdout = {row.code for row in rows if row.split == "holdout"}
    dev = {row.code for row in rows if row.split == "dev"}
    return BenchmarkResult(
        id=new_id("ben"),
        benchmark="zoo",
        platform_version="0.3.0",
        spec_hash=spec_hash,
        seed=7,
        started_at=_WHEN,
        finished_at=_WHEN,
        expected=rows,
        recall=_recall(holdout),
        false_positives=holdout_fp or FalsePositives(rate=_proportion(0)),
        reference=SplitScore(
            recall=_recall(dev),
            false_positives=dev_fp or FalsePositives(rate=_proportion(0)),
        ),
        coverage=_coverage(holdout, dev),
    )


def _publish(result: BenchmarkResult, *, version: str = "0.3.0"):
    published = to_published(result, project="zoo", sandbox_profile=SandboxProfile.NONE)
    return published.model_copy(update={"platform_version": version})


def test_concordant_pairs_and_an_improvement_pass() -> None:
    published = _publish(
        _result(
            (
                _outcome("invents", "RSN-003", "dev"),
                _outcome("refunds", "RSN-003", "holdout", status="fn"),
            )
        )
    )
    candidate = _result(
        (
            _outcome("invents", "RSN-003", "dev"),
            _outcome("refunds", "RSN-003", "holdout"),
        )
    )
    compared = compare_benchmark(candidate, published)

    assert compared.passed
    assert compared.regressions == ()
    assert compared.baseline_version == "0.3.0"
    assert compared.spec_changed is False
    holdout = next(row for row in compared.categories if row.split == "holdout")
    assert holdout.candidate_only == 1
    assert holdout.baseline_only == 0
    assert holdout.significant_drop is False
    assert holdout.p_value == mcnemar_exact(0, 1)


def test_a_miss_fails_and_six_misses_are_a_significant_drop() -> None:
    one = _outcome("invents", "RSN-003", "holdout")
    published = _publish(_result((one,)))
    missed = compare_benchmark(
        _result((_outcome("invents", "RSN-003", "holdout", status="fn"),)), published
    )

    assert missed.passed is False
    assert missed.regressions[0].code == "RSN-003"
    assert missed.regressions[0].category == "RSN"
    assert missed.regressions[0].agent == "invents"
    assert missed.categories[0].p_value == mcnemar_exact(1, 0)
    assert missed.categories[0].significant_drop is False

    rows = tuple(_outcome(f"agent-{index}", "RSN-003", "holdout") for index in range(6))
    wide = _publish(_result(rows))
    flipped = tuple(
        _outcome(f"agent-{index}", "RSN-003", "holdout", status="fn") for index in range(6)
    )
    dropped = compare_benchmark(_result(flipped), wide)
    assert dropped.categories[0].baseline_only == 6
    assert dropped.categories[0].p_value == pytest.approx(mcnemar_exact(6, 0))
    assert dropped.categories[0].p_value < DROP_ALPHA
    assert dropped.categories[0].significant_drop is True
    assert mcnemar_exact(5, 0) > DROP_ALPHA


def test_a_changed_zoo_lists_new_and_missing_rows_without_counting_them() -> None:
    published = _publish(
        _result(
            (
                _outcome("invents", "RSN-003", "dev"),
                _outcome("old", "TOOL-002", "holdout"),
            ),
            spec_hash=_DIGEST,
        )
    )
    candidate = _result(
        (
            _outcome("invents", "RSN-003", "dev", status="fn"),
            _outcome("fresh", "TOOL-002", "holdout"),
        ),
        spec_hash=_OTHER,
    )
    compared = compare_benchmark(candidate, published)

    assert compared.spec_changed is True
    assert [item.agent for item in compared.added] == ["fresh"]
    assert [item.agent for item in compared.removed] == ["old"]
    assert [item.agent for item in compared.regressions] == ["invents"]
    assert compared.passed is False


def test_moving_an_agent_to_holdout_is_not_a_regression() -> None:
    published = _publish(_result((_outcome("refunds", "RSN-003", "dev"),)))
    candidate = _result((_outcome("refunds", "RSN-003", "holdout"),))
    compared = compare_benchmark(candidate, published)

    assert compared.regressions == ()
    assert compared.passed
    assert compared.removed[0].split == "dev"
    assert compared.added[0].split == "holdout"


def test_no_published_file_passes_unless_a_golden_agent_has_a_finding() -> None:
    clean = compare_benchmark(_result((_outcome("invents", "RSN-003", "dev"),)), None)
    assert clean.baseline_version is None
    assert clean.passed
    assert clean.categories == ()

    marked = _result(
        (_outcome("invents", "RSN-003", "dev"),),
        holdout_fp=_positives("quotes", "support/status"),
        dev_fp=_positives("careful", "support/refund"),
    )
    compared = compare_benchmark(marked, None)
    assert compared.passed is False
    assert [item.split for item in compared.false_positives] == ["holdout", "dev"]
    assert compared.false_positives[0].agent == "quotes"
    assert compared.false_positives[1].case == "support/refund"


def test_a_duplicate_expected_finding_is_rejected() -> None:
    row = _outcome("invents", "RSN-003", "dev", tool="issue_refund")
    again = _outcome("invents", "RSN-003", "dev", tool="lookup_order")
    with pytest.raises(ComparisonError, match="invents dev support/refund RSN-003"):
        compare_benchmark(_result((row, again)), None)


def test_both_false_negatives_are_concordant() -> None:
    row = _outcome("invents", "RSN-003", "dev", status="fn")
    compared = compare_benchmark(_result((row,)), _publish(_result((row,))))
    assert compared.passed
    assert compared.categories[0].concordant == 1
    assert compared.categories[0].p_value == 1.0


def test_the_baseline_is_the_newest_file_not_above_the_ceiling(tmp_path: Path) -> None:
    older = _publish(_result((_outcome("invents", "RSN-003", "dev"),)), version="0.2.0")
    current = _publish(_result((_outcome("invents", "RSN-003", "dev"),)), version="0.3.0")
    newer = _publish(_result((_outcome("invents", "RSN-003", "dev"),)), version="0.10.0")
    for published, seed in ((older, 2), (current, 4), (newer, 9)):
        path = tmp_path / f"{published.platform_version}.json"
        path.write_text(
            published.model_copy(update={"seed": seed}).model_dump_json(), encoding="utf-8"
        )
    (tmp_path / "notes.txt").write_text("skip", encoding="utf-8")
    (tmp_path / "readme.json").write_text("[]", encoding="utf-8")
    (tmp_path / "nested").mkdir()

    chosen = baseline_published(tmp_path, "0.9.0")
    assert chosen is not None
    assert chosen.platform_version == "0.3.0"
    assert chosen.seed == 4
    assert baseline_published(tmp_path, "0.3.0.dev1") is None
    assert baseline_published(tmp_path / "missing", "0.3.0") is None
    assert baseline_published(tmp_path, "0.1.0") is None

    broken = tmp_path / "0.1.0.json"
    broken.write_text("{", encoding="utf-8")
    with pytest.raises(PublishedBenchmarkError):
        baseline_published(tmp_path, "0.1.0")
