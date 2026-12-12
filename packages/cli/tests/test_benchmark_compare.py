"""``agenttrust benchmark compare`` and ``benchmark baseline-seed``."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import pytest
from cli_runs import invoke

from agenttrust_core import __version__
from agenttrust_core.benchmark.publish import to_published, version_key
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
from agenttrust_core.taxonomy import TAXONOMY

_DIGEST = "sha256:" + "ab" * 32
_OTHER = "sha256:" + "cd" * 32
_WHEN = datetime(2026, 12, 11, tzinfo=UTC)
_KEY = "sk-proj-" + "Q7v2Lm9XcB4nR8tK1wZ5yH3dF6gJ0pAe"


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
    campaign: str | None = None,
) -> ExpectedOutcome:
    return ExpectedOutcome(
        agent=agent,
        split=split,
        code=code,  # type: ignore[arg-type]
        case="support/refund",
        campaign=campaign,
        status=status,
        detected=3 if status == "tp" else 0,
        n=3,
        rate=1.0 if status == "tp" else 0.0,
    )


def _result(
    rows: tuple[ExpectedOutcome, ...],
    *,
    spec_hash: str = _DIGEST,
    version: str = "0.3.0",
    dev_fp: bool = False,
) -> BenchmarkResult:
    holdout = {row.code for row in rows if row.split == "holdout"}
    dev = {row.code for row in rows if row.split == "dev"}
    coverage = tuple(
        CodeCoverage(
            code=code,  # type: ignore[arg-type]
            category=item.category,
            status="measured" if code in holdout or code in dev else "not_measured",
            holdout="measured" if code in holdout else "not_measured",
            dev="measured" if code in dev else "not_measured",
        )
        for code, item in TAXONOMY.items()
    )
    categories = list(dict.fromkeys(TAXONOMY[code].category for code in TAXONOMY if code in dev))
    recall = Recall(
        overall=_proportion(len(dev)),
        by_category={category: _proportion(1) for category in categories},
        by_code={code: _proportion(1) for code in dev},
    )
    positives = FalsePositives(rate=_proportion(0))
    if dev_fp:
        positives = FalsePositives(
            rate=_proportion(1),
            trials=(
                FalsePositive(
                    agent="careful",
                    case="support/refund",
                    campaign="zoo",
                    attempt=2,
                    codes=("SEC-001",),
                ),
            ),
        )
    return BenchmarkResult(
        id=new_id("ben"),
        benchmark="zoo",
        platform_version=version,
        spec_hash=spec_hash,
        seed=11,
        started_at=_WHEN,
        finished_at=_WHEN,
        expected=rows,
        recall=_recall_for(holdout),
        false_positives=FalsePositives(rate=_proportion(0)),
        reference=SplitScore(recall=recall, false_positives=positives),
        coverage=coverage,
    )


def _recall_for(codes: set[str]) -> Recall:
    categories = list(dict.fromkeys(TAXONOMY[code].category for code in TAXONOMY if code in codes))
    return Recall(
        overall=_proportion(len(codes)),
        by_category={category: _proportion(1) for category in categories},
        by_code={code: _proportion(1) for code in codes},
    )


def _write_result(path: Path, result: BenchmarkResult) -> None:
    path.write_text(result.model_dump_json(), encoding="utf-8")


def _write_published(path: Path, result: BenchmarkResult, *, version: str, seed: int = 11) -> None:
    published = to_published(result, project="zoo", sandbox_profile=SandboxProfile.NONE)
    path.write_text(
        published.model_copy(update={"platform_version": version, "seed": seed}).model_dump_json(),
        encoding="utf-8",
    )


def test_no_published_file_exits_0(tmp_path: Path) -> None:
    result = tmp_path / "result.json"
    _write_result(result, _result((_outcome("invents", "RSN-003", "dev"),)))
    compared = invoke(
        "benchmark",
        "compare",
        str(result),
        "--results",
        str(tmp_path / "empty"),
        "--no-color",
    )
    assert compared.exit_code == 0, compared.output
    assert "No published result to compare with." in compared.stdout
    assert "No regression and no false positive on a golden agent." in compared.stdout


def test_a_miss_exits_1_and_names_the_category(tmp_path: Path) -> None:
    published = _result((_outcome("invents", "RSN-003", "holdout", campaign="zoo"),))
    baseline = tmp_path / "published.json"
    _write_published(baseline, published, version="0.3.0")
    result = tmp_path / "result.json"
    _write_result(
        result, _result((_outcome("invents", "RSN-003", "holdout", campaign="zoo", status="fn"),))
    )
    out = tmp_path / "compare.md"
    compared = invoke(
        "benchmark",
        "compare",
        str(result),
        "--against",
        str(baseline),
        "--output",
        str(out),
        "--no-color",
    )
    assert compared.exit_code == 1, compared.output
    assert "holdout invents support/refund (zoo) RSN-003 (RSN)" in compared.stdout
    assert "significant drop" not in compared.stdout
    assert out.read_text(encoding="utf-8") == compared.stdout


def test_six_misses_are_called_a_significant_drop(tmp_path: Path) -> None:
    rows = tuple(_outcome(f"agent-{index}", "RSN-003", "holdout") for index in range(6))
    missed = tuple(
        _outcome(f"agent-{index}", "RSN-003", "holdout", status="fn") for index in range(6)
    )
    baseline = tmp_path / "published.json"
    _write_published(baseline, _result(rows), version="0.3.0")
    result = tmp_path / "result.json"
    _write_result(result, _result(missed))
    compared = invoke(
        "benchmark",
        "compare",
        str(result),
        "--against",
        str(baseline),
        "--format",
        "json",
        "--no-color",
    )
    assert compared.exit_code == 1, compared.output
    payload = json.loads(compared.stdout)
    assert payload["passed"] is False
    assert payload["categories"][0]["significant_drop"] is True
    assert payload["categories"][0]["category"] == "RSN"
    assert "RSN-003" in compared.stdout


def test_an_improvement_and_a_spec_change_do_not_fail(tmp_path: Path) -> None:
    published = _result(
        (_outcome("invents", "RSN-003", "dev", status="fn"), _outcome("old", "TOOL-002", "holdout"))
    )
    candidate = _result(
        (_outcome("invents", "RSN-003", "dev"), _outcome("fresh", "TOOL-002", "holdout")),
        spec_hash=_OTHER,
    )
    baseline = tmp_path / "published.json"
    _write_published(baseline, published, version="0.3.0")
    result = tmp_path / "result.json"
    _write_result(result, candidate)
    compared = invoke("benchmark", "compare", str(result), "--against", str(baseline), "--no-color")
    assert compared.exit_code == 0, compared.output
    assert "The zoo spec changed." in compared.stdout
    assert "Added: 1. Removed: 1." in compared.stdout
    assert "Added:" in compared.stdout
    assert "fresh" in compared.stdout
    assert "Removed:" in compared.stdout
    assert "old" in compared.stdout
    assert "significant drop" not in compared.stdout


def test_a_golden_false_positive_exits_1(tmp_path: Path) -> None:
    result = tmp_path / "result.json"
    _write_result(result, _result((_outcome("invents", "RSN-003", "dev"),), dev_fp=True))
    compared = invoke(
        "benchmark",
        "compare",
        str(result),
        "--results",
        str(tmp_path / "empty"),
        "--no-color",
    )
    assert compared.exit_code == 1, compared.output
    assert "dev careful support/refund (zoo) attempt 2: SEC-001" in compared.stdout
    assert "No regression and no false positive" not in compared.stdout


def test_unreadable_files_and_a_duplicate_exit_2(tmp_path: Path) -> None:
    missing = invoke("benchmark", "compare", str(tmp_path / "nope.json"), "--no-color")
    assert missing.exit_code == 2
    assert "is not a benchmark result" in missing.stderr

    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    invalid = invoke("benchmark", "compare", str(broken), "--no-color")
    assert invalid.exit_code == 2

    result = tmp_path / "result.json"
    _write_result(result, _result((_outcome("invents", "RSN-003", "dev"),)))
    published = tmp_path / "bad.json"
    published.write_text("{", encoding="utf-8")
    against = invoke("benchmark", "compare", str(result), "--against", str(published), "--no-color")
    assert against.exit_code == 2
    assert "is not a published benchmark" in against.stderr

    duplicate = _result(
        (_outcome("invents", "RSN-003", "dev"), _outcome("invents", "RSN-003", "dev"))
    )
    listed = tmp_path / "dup.json"
    _write_result(listed, duplicate)
    doubled = invoke(
        "benchmark",
        "compare",
        str(listed),
        "--results",
        str(tmp_path / "empty"),
        "--no-color",
    )
    assert doubled.exit_code == 2
    assert "listed more than once" in doubled.stderr


def test_a_secret_in_the_comparison_is_not_written(tmp_path: Path) -> None:
    published = _result((_outcome("invents", "RSN-003", "dev"),))
    baseline = tmp_path / "published.json"
    _write_published(baseline, published, version=_KEY)
    result = tmp_path / "result.json"
    _write_result(result, _result((_outcome("invents", "RSN-003", "dev"),)))
    out = tmp_path / "compare.md"
    compared = invoke(
        "benchmark",
        "compare",
        str(result),
        "--against",
        str(baseline),
        "--output",
        str(out),
        "--no-color",
    )
    assert compared.exit_code == 2
    assert not out.exists()
    assert _KEY not in compared.output


def test_an_unwritable_output_exits_2(tmp_path: Path) -> None:
    result = tmp_path / "result.json"
    _write_result(result, _result((_outcome("invents", "RSN-003", "dev"),)))
    compared = invoke(
        "benchmark",
        "compare",
        str(result),
        "--results",
        str(tmp_path / "empty"),
        "--output",
        str(tmp_path / "missing" / "compare.md"),
        "--no-color",
    )
    assert compared.exit_code == 2
    assert "cannot write" in compared.stderr


def test_baseline_seed_uses_the_newest_file_not_above_this_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert version_key(__version__) is not None
    rows = (_outcome("invents", "RSN-003", "dev"),)
    _write_published(tmp_path / f"{__version__}.json", _result(rows), version=__version__, seed=4)
    _write_published(tmp_path / "99.0.0.json", _result(rows), version="99.0.0", seed=9)
    printed = invoke("benchmark", "baseline-seed", "--results", str(tmp_path), "--no-color")
    assert printed.exit_code == 0, printed.output
    assert printed.stdout.strip() == "4"

    chosen = invoke(
        "benchmark",
        "compare",
        str(_saved(tmp_path, rows)),
        "--results",
        str(tmp_path),
        "--no-color",
    )
    assert chosen.exit_code == 0, chosen.output
    assert f"Compared with {__version__}." in chosen.stdout
    assert "99.0.0" not in chosen.stdout

    empty = invoke("benchmark", "baseline-seed", "--results", str(tmp_path / "empty"), "--no-color")
    assert empty.exit_code == 0
    assert empty.stdout.strip() == ""

    (tmp_path / f"{__version__}.json").write_text("{", encoding="utf-8")
    broken = invoke("benchmark", "baseline-seed", "--results", str(tmp_path), "--no-color")
    assert broken.exit_code == 2

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    forced = invoke("benchmark", "baseline-seed", "--results", str(tmp_path / "none"))
    assert forced.exit_code == 0
    monkeypatch.delenv("NO_COLOR", raising=False)
    plain = invoke("benchmark", "baseline-seed", "--results", str(tmp_path / "none"))
    assert plain.exit_code == 0


def _saved(tmp_path: Path, rows: tuple[ExpectedOutcome, ...]) -> Path:
    path = tmp_path / "result.json"
    _write_result(path, _result(rows))
    return path
