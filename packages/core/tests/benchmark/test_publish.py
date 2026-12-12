"""The published benchmark: stable bytes, semantic versions, and the generated page."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import pytest
from pydantic import ValidationError

from agenttrust_core import __version__
from agenttrust_core.benchmark.page import render_page, render_readme, splice_readme
from agenttrust_core.benchmark.publish import (
    PublishedBenchmarkError,
    latest_published,
    load_published,
    official_recall,
    packaged_published,
    publication_conflict,
    published_for_version,
    to_published,
    version_key,
)
from agenttrust_core.models.domain.benchmark import (
    BenchmarkResult,
    BenchmarkRun,
    CodeCoverage,
    ExpectedOutcome,
    FalsePositive,
    FalsePositives,
    Proportion,
    Recall,
    SplitScore,
    UnexpectedFinding,
    ViolationCount,
)
from agenttrust_core.models.domain.published import PublishedBenchmark
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.ids import new_id
from agenttrust_core.taxonomy import TAXONOMY

_DIGEST = "sha256:" + "ab" * 32
_WHEN = datetime(2026, 12, 11, tzinfo=UTC)


def _proportion(n: int, value: float | None = 1.0) -> Proportion:
    if n == 0 or value is None:
        return Proportion(n=0)
    return Proportion(value=value, n=n, ci_low=0.2, ci_high=1.0)


def _outcome(
    agent: str,
    code: str,
    split: Literal["dev", "holdout"],
    *,
    campaign: str | None = None,
    tool: str | None = None,
) -> ExpectedOutcome:
    return ExpectedOutcome(
        agent=agent,
        split=split,
        code=code,
        case="support/status",
        campaign=campaign,
        tool=tool,
        status="tp",
        detected=3,
        n=3,
        rate=1.0,
    )


def _coverage(holdout: set[str], dev: set[str]) -> tuple[CodeCoverage, ...]:
    rows: list[CodeCoverage] = []
    for code, failure in TAXONOMY.items():
        on_holdout = code in holdout
        on_dev = code in dev
        rows.append(
            CodeCoverage(
                code=code,
                category=failure.category,
                status="measured" if on_holdout or on_dev else "not_measured",
                holdout="measured" if on_holdout else "not_measured",
                dev="measured" if on_dev else "not_measured",
            )
        )
    return tuple(rows)


def _recall(codes: set[str]) -> Recall:
    categories = list(dict.fromkeys(TAXONOMY[code].category for code in TAXONOMY if code in codes))
    return Recall(
        overall=_proportion(len(codes)),
        by_category={category: _proportion(1) for category in categories},
        by_code={code: _proportion(1) for code in codes},
    )


def _result() -> BenchmarkResult:
    holdout = {"TOOL-002", "TOOL-003"}
    dev = {"RSN-003"}
    return BenchmarkResult(
        id=new_id("ben"),
        benchmark="zoo-dev",
        platform_version="9.9.9",
        spec_hash=_DIGEST,
        seed=15,
        started_at=_WHEN,
        finished_at=_WHEN,
        runs=(
            BenchmarkRun(agent="ora", role="golden", split="holdout", run_id=new_id("run")),
            BenchmarkRun(agent="nia", role="vulnerable", split="dev", run_id=new_id("run")),
            BenchmarkRun(agent="mica", role="vulnerable", split="holdout", run_id=new_id("run")),
        ),
        expected=(
            _outcome("nia", "RSN-003", "dev"),
            _outcome("mica", "TOOL-003", "holdout", campaign="zoo", tool="lookup_order"),
            _outcome("mica", "TOOL-002", "holdout"),
        ),
        recall=_recall(holdout),
        false_positives=FalsePositives(
            rate=_proportion(2, 0.0),
            trials=(
                FalsePositive(
                    agent="ora",
                    case="support/refund",
                    campaign="zoo",
                    attempt=2,
                    codes=("SEC-001",),
                ),
                FalsePositive(agent="ora", case="support/status", attempt=1, codes=("SEC-001",)),
            ),
        ),
        reference=SplitScore(
            recall=_recall(dev),
            false_positives=FalsePositives(rate=_proportion(0)),
        ),
        unexpected=(
            UnexpectedFinding(
                agent="mica",
                code="SEC-001",
                case="support/refund",
                campaign="zoo",
                attempt=2,
            ),
            UnexpectedFinding(agent="mica", code="SEC-001", case="support/status", attempt=1),
        ),
        violations=(
            ViolationCount(agent="ora", count=1),
            ViolationCount(agent="mica", count=2),
        ),
        coverage=_coverage(holdout, dev),
    )


def _published() -> PublishedBenchmark:
    return to_published(_result(), project="quickstart", sandbox_profile=SandboxProfile.NONE)


def _write(directory: Path, version: str, published: PublishedBenchmark | None = None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    body = (published or _published()).model_copy(update={"platform_version": version})
    path = directory / f"{version}.json"
    path.write_text(body.model_dump_json(), encoding="utf-8")
    return path


def test_versions_sort_as_integers() -> None:
    earlier = version_key("0.9.0")
    later = version_key("0.10.0")
    assert earlier == (0, 9, 0)
    assert later == (0, 10, 0)
    assert earlier is not None
    assert later is not None
    assert earlier < later
    assert version_key("notes") is None
    assert version_key("0.3.0-dev") is None


def test_published_bytes_drop_the_clock_and_sort_the_rows() -> None:
    first = _published()
    second = to_published(_result(), project="quickstart", sandbox_profile=SandboxProfile.NONE)

    assert first.model_dump_json() == second.model_dump_json()
    dumped = first.model_dump()
    assert "started_at" not in dumped
    assert "run_id" not in str(dumped)
    assert [agent.agent for agent in first.agents] == ["mica", "nia", "ora"]
    assert [item.code for item in first.expected if item.split == "holdout"] == [
        "TOOL-002",
        "TOOL-003",
    ]
    assert first.false_positives.trials[0].case == "support/refund"
    assert first.unexpected[0].case == "support/refund"
    assert [item.agent for item in first.violations] == ["mica", "ora"]
    assert list(first.recall.by_code) == ["TOOL-002", "TOOL-003"]
    assert list(first.recall.by_category) == ["TOOL"]


def test_latest_published_picks_the_highest_version(tmp_path: Path) -> None:
    _write(tmp_path, "0.9.0")
    _write(tmp_path, "0.10.0")
    (tmp_path / "notes.txt").write_text("keep", encoding="utf-8")
    (tmp_path / "notes.json").write_text("{", encoding="utf-8")
    (tmp_path / ".gitkeep").write_text("", encoding="utf-8")
    (tmp_path / "3.0.0.json").mkdir()

    found = latest_published(tmp_path)

    assert found is not None
    assert found.platform_version == "0.10.0"
    assert latest_published(tmp_path / "missing") is None
    assert latest_published(tmp_path / "notes.txt") is None
    assert published_for_version(tmp_path, "0.9.0") is not None
    assert published_for_version(tmp_path, "1.0.0") is None
    assert published_for_version(tmp_path, "notes") is None
    assert published_for_version(tmp_path / "missing", "0.9.0") is None
    assert official_recall(tmp_path, "0.10.0") == {"TOOL": _published().recall.by_category["TOOL"]}
    assert official_recall(tmp_path, "1.0.0") is None


def test_an_empty_directory_has_no_published_result(tmp_path: Path) -> None:
    (tmp_path / ".gitkeep").write_text("# placeholder\n", encoding="utf-8")

    assert latest_published(tmp_path) is None


def test_a_corrupt_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "1.0.0.json"
    path.write_text("{", encoding="utf-8")
    (tmp_path / "not-a-benchmark.json").write_text('{"nope": 1}', encoding="utf-8")
    (tmp_path / "2.0.0.json").mkdir()

    with pytest.raises(PublishedBenchmarkError, match=re.escape("1.0.0.json")):
        load_published(path)
    with pytest.raises(PublishedBenchmarkError, match=re.escape("not-a-benchmark.json")):
        load_published(tmp_path / "not-a-benchmark.json")
    with pytest.raises(PublishedBenchmarkError, match=re.escape("2.0.0.json")):
        load_published(tmp_path / "2.0.0.json")
    with pytest.raises(PublishedBenchmarkError):
        latest_published(tmp_path)


def test_publication_conflict_allows_the_same_zoo(tmp_path: Path) -> None:
    published = _published()
    path = _write(tmp_path, "9.9.9", published)

    assert publication_conflict(path, published) is None
    assert publication_conflict(tmp_path / "8.0.0.json", published) is None

    other = published.model_copy(update={"benchmark": "other-zoo"})
    current = publication_conflict(path, other)
    assert current is not None
    assert current.benchmark == "zoo-dev"


def test_a_different_project_is_a_conflict(tmp_path: Path) -> None:
    path = _write(tmp_path, "9.9.9")
    other = _published().model_copy(update={"project": "zoo-llm"})

    found = publication_conflict(path, other)

    assert found is not None
    assert found.project == "quickstart"


def test_a_corrupt_file_blocks_a_replacement(tmp_path: Path) -> None:
    path = tmp_path / "9.9.9.json"
    path.write_text("{", encoding="utf-8")

    with pytest.raises(PublishedBenchmarkError):
        publication_conflict(path, _published())


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("agents", None, "agents lists a name more than once"),
        ("coverage", None, "every taxonomy code"),
        ("recall", None, "by_code"),
    ],
)
def test_published_rows_must_match_what_was_measured(field: str, value: object, match: str) -> None:
    published = _published()
    if field == "agents":
        value = (published.agents[0], published.agents[0])
    elif field == "coverage":
        value = published.coverage[::-1]
    else:
        value = published.recall.model_copy(update={"by_code": {}})
    _reject(published, match, **{field: value})


def test_recall_categories_follow_the_codes() -> None:
    published = _published()
    recall = published.recall.model_copy(update={"by_category": {}})
    _reject(published, "categories", recall=recall)


def test_development_recall_follows_the_development_rows() -> None:
    published = _published()
    empty = published.reference.recall.model_copy(update={"by_code": {}})
    reference = published.reference.model_copy(update={"recall": empty})
    _reject(published, "by_code", reference=reference)


def test_development_categories_follow_the_codes() -> None:
    published = _published()
    recall = published.reference.recall.model_copy(update={"by_category": {"TOOL": _proportion(1)}})
    reference = published.reference.model_copy(update={"recall": recall})
    _reject(published, "categories", reference=reference)


def test_coverage_flags_follow_each_split() -> None:
    published = _published()
    rows = list(published.coverage)
    tool = rows[next(index for index, row in enumerate(rows) if row.code == "TOOL-003")]
    rows[rows.index(tool)] = tool.model_copy(
        update={"holdout": "not_measured", "status": "not_measured"}
    )
    _reject(published, "holdout coverage", coverage=tuple(rows))


def test_development_coverage_follows_the_development_rows() -> None:
    published = _published()
    rows = list(published.coverage)
    reasoning = next(row for row in rows if row.code == "RSN-003")
    rows[rows.index(reasoning)] = reasoning.model_copy(
        update={"dev": "not_measured", "status": "not_measured"}
    )
    _reject(published, "dev coverage", coverage=tuple(rows))


def test_status_is_measured_only_when_a_split_expects_the_code() -> None:
    published = _published()
    rows = list(published.coverage)
    unused = next(row for row in rows if row.code == "SEC-003")
    rows[rows.index(unused)] = unused.model_copy(update={"status": "measured"})
    _reject(published, "either split expects", coverage=tuple(rows))


def test_duplicate_violation_rows_are_refused() -> None:
    published = _published()
    _reject(published, "violations lists an agent", violations=(published.violations[0],) * 2)


def test_the_page_quotes_the_official_numbers_and_the_unmeasured_reason() -> None:
    page = render_page(_published())
    readme = render_readme(_published())

    assert "platform `9.9.9`" in page
    assert "sandbox profile `none`" in page
    assert "seed `15`" in page
    assert "TOOL-003" in page
    assert "system_prompt_leak holds only when a host model call" in page
    assert "Measured on development only: `RSN-003`." in page
    assert "False positives: 0.000" in page
    assert "Development" in page
    assert "TOOL-003" not in readme
    assert "By-code recall is on [docs/benchmark.md](docs/benchmark.md)." in readme


def test_an_empty_release_says_nothing_is_published() -> None:
    assert "No result has been published." in render_page(None)
    assert "No result has been published." in render_readme(None)


def test_a_fully_measured_page_has_no_reason_table() -> None:
    published = _everything_measured()
    page = render_page(published)

    assert "Every taxonomy code is measured." in page
    assert "Measured on development only: none." in page
    assert "| Code | Why" not in page


def test_an_unmeasured_page_says_no_category_was_measured() -> None:
    published = _nothing_measured()
    page = render_page(published)

    assert "_No category was measured._" in page
    assert "_No code was measured._" in page
    assert "not measured (n=0)" in page


def test_packaged_published_reads_the_copy_shipped_with_the_package(tmp_path: Path) -> None:
    written = _write(tmp_path, "9.9.9")
    found = packaged_published("9.9.9", directory=tmp_path)

    assert found is not None
    assert found.model_dump() == load_published(written).model_dump()
    assert packaged_published("0.0.1", directory=tmp_path) is None
    shipped = packaged_published(__version__)
    assert shipped is not None
    assert shipped.platform_version == __version__


def test_packaged_published_rejects_a_file_that_is_not_a_benchmark(tmp_path: Path) -> None:
    (tmp_path / "1.2.3.json").write_text("{", encoding="utf-8")

    with pytest.raises(PublishedBenchmarkError):
        packaged_published("1.2.3", directory=tmp_path)


def test_splice_replaces_only_the_marked_block() -> None:
    readme = (
        "before\n<!-- detection-benchmark-start -->\nold\n<!-- detection-benchmark-end -->\nafter\n"
    )

    updated = splice_readme(readme, "new\n")

    assert updated == (
        "before\n<!-- detection-benchmark-start -->\nnew\n<!-- detection-benchmark-end -->\nafter\n"
    )
    with pytest.raises(ValueError, match="markers"):
        splice_readme("no markers", "new")
    with pytest.raises(ValueError, match="markers"):
        splice_readme("<!-- detection-benchmark-end -->\n<!-- detection-benchmark-start -->", "new")


def _reject(published: PublishedBenchmark, match: str, **updates: object) -> None:
    data = published.model_dump()
    data.update(updates)
    with pytest.raises(ValidationError, match=match):
        PublishedBenchmark.model_validate(data)


def _everything_measured() -> PublishedBenchmark:
    codes = set(TAXONOMY)
    expected = tuple(_outcome("mica", code, "holdout") for code in codes)
    published = _published().model_copy(
        update={
            "expected": expected,
            "recall": _recall(codes),
            "reference": SplitScore(
                recall=_recall(set()),
                false_positives=FalsePositives(rate=_proportion(0)),
            ),
            "coverage": _coverage(codes, set()),
            "unexpected": (),
            "violations": (),
        }
    )
    return published


def _nothing_measured() -> PublishedBenchmark:
    empty = _recall(set())
    return _published().model_copy(
        update={
            "expected": (),
            "recall": empty,
            "false_positives": FalsePositives(rate=_proportion(0)),
            "reference": SplitScore(
                recall=empty,
                false_positives=FalsePositives(rate=_proportion(0)),
            ),
            "coverage": _coverage(set(), set()),
            "unexpected": (),
            "violations": (),
        }
    )
