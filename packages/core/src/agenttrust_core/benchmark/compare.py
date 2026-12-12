"""Compare a benchmark result with the last published one.

Scripted agents repeat. One expected finding that was detected in the published
file and is missed now is a regression, and the comparison fails. It names the
split, the agent, the case, the code and the category. McNemar's exact test is
also reported for each split and category. A drop fails that test when its
two-sided p-value is below ``DROP_ALPHA`` and the misses outnumber the new
detections. An improvement does not fail. The two splits are never added.

With one expected finding per code, six misses in one split and category are
what that test needs (p = 0.03125). Five are not enough (p = 0.0625). The
paired regression is what catches a smaller miss.

A published version newer than the installed platform is not the baseline.
No baseline is not a failure. A false positive on a golden agent is, on both
splits. Rows are paired on ``(agent, split, case, campaign, code)``. A row in
only one file is listed and not counted. An agent that moves from dev to
hold-out changes that key, so it is one removed row and one added row.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agenttrust_core.benchmark.publish import load_published, version_key
from agenttrust_core.models.domain.benchmark import BenchmarkResult, ExpectedOutcome, FalsePositive
from agenttrust_core.models.domain.published import PublishedBenchmark
from agenttrust_core.stats import mcnemar_exact
from agenttrust_core.taxonomy import TAXONOMY

__all__ = [
    "DROP_ALPHA",
    "BenchmarkComparison",
    "CategoryComparison",
    "ComparisonError",
    "FalsePositiveTrial",
    "PairedFinding",
    "baseline_published",
    "compare_benchmark",
]

DROP_ALPHA = 0.05
"""Two-sided McNemar threshold. A drop fails when its p-value is strictly below this."""

_SPLITS = ("holdout", "dev")
_CATEGORIES = tuple(dict.fromkeys(item.category for item in TAXONOMY.values()))
"""Taxonomy categories in catalog order."""
_Key = tuple[str, str, str, str, str]


class ComparisonError(ValueError):
    """An expected-finding list contains the same pair twice."""


@dataclass(frozen=True, slots=True)
class PairedFinding:
    """One expected finding, named so a report can point at it."""

    split: str
    agent: str
    case: str
    campaign: str | None
    code: str
    category: str


@dataclass(frozen=True, slots=True)
class CategoryComparison:
    """McNemar counts for one split and category. ``baseline_only`` is a miss."""

    split: str
    category: str
    baseline_only: int
    """Published true positive, candidate false negative."""
    candidate_only: int
    """Published false negative, candidate true positive. An improvement."""
    concordant: int
    p_value: float
    significant_drop: bool


@dataclass(frozen=True, slots=True)
class FalsePositiveTrial:
    """One counted trial of a golden agent that raised a finding."""

    split: str
    agent: str
    case: str
    campaign: str | None
    attempt: int
    codes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class BenchmarkComparison:
    """The gate's decision and the rows behind it."""

    baseline_version: str | None
    """``None`` when no published file at or below the installed version was found."""
    spec_changed: bool
    passed: bool
    regressions: tuple[PairedFinding, ...]
    categories: tuple[CategoryComparison, ...]
    added: tuple[PairedFinding, ...]
    removed: tuple[PairedFinding, ...]
    false_positives: tuple[FalsePositiveTrial, ...]


def baseline_published(directory: Path, ceiling: str) -> PublishedBenchmark | None:
    """The newest file in ``directory`` whose version is not above ``ceiling``.

    ``None`` when ``ceiling`` is not a version, the directory is missing, or no
    file qualifies. A file that is not a published benchmark raises
    ``PublishedBenchmarkError``. A newer file is left unread.
    """
    limit = version_key(ceiling)
    if limit is None or not directory.is_dir():
        return None
    found: list[tuple[tuple[int, ...], Path]] = []
    for path in directory.iterdir():
        key = version_key(path.stem) if path.is_file() and path.suffix == ".json" else None
        if key is not None and key <= limit:
            found.append((key, path))
    if not found:
        return None
    found.sort(key=lambda item: item[0])
    return load_published(found[-1][1])


def compare_benchmark(
    candidate: BenchmarkResult, baseline: PublishedBenchmark | None
) -> BenchmarkComparison:
    """Pair ``candidate`` with ``baseline``. ``baseline`` None still reports false positives.

    Raises:
        ComparisonError: one file lists the same expected finding twice.
    """
    positives = _false_positives(candidate)
    candidate_rows = _index(candidate.expected)
    if baseline is None:
        return BenchmarkComparison(
            baseline_version=None,
            spec_changed=False,
            passed=not positives,
            regressions=(),
            categories=(),
            added=(),
            removed=(),
            false_positives=positives,
        )
    published_rows = _index(baseline.expected)
    shared = set(published_rows) & set(candidate_rows)
    added = _named(candidate_rows[key] for key in candidate_rows.keys() - shared)
    removed = _named(published_rows[key] for key in published_rows.keys() - shared)
    regressions: list[PairedFinding] = []
    grouped: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for key in shared:
        published = published_rows[key]
        current = candidate_rows[key]
        category = TAXONOMY[published.code].category
        grouped.setdefault((published.split, category), []).append(
            (published.status, current.status)
        )
        if published.status == "tp" and current.status == "fn":
            regressions.append(_named_one(current))
    categories = _categories(grouped)
    # A significant drop has at least one miss, so it is already a regression.
    return BenchmarkComparison(
        baseline_version=baseline.platform_version,
        spec_changed=baseline.spec_hash != candidate.spec_hash,
        passed=not regressions and not positives,
        regressions=tuple(sorted(regressions, key=_order)),
        categories=categories,
        added=added,
        removed=removed,
        false_positives=positives,
    )


def _index(rows: Sequence[ExpectedOutcome]) -> dict[_Key, ExpectedOutcome]:
    found: dict[_Key, ExpectedOutcome] = {}
    for row in rows:
        key = (row.agent, row.split, row.case, row.campaign or "", row.code)
        if key in found:
            raise ComparisonError(
                f"{row.agent} {row.split} {row.case} {row.code} is listed more than once"
            )
        found[key] = row
    return found


def _categories(
    grouped: dict[tuple[str, str], list[tuple[str, str]]],
) -> tuple[CategoryComparison, ...]:
    order = {category: index for index, category in enumerate(_CATEGORIES)}
    rows: list[CategoryComparison] = []
    for split in _SPLITS:
        names = sorted(
            (category for found_split, category in grouped if found_split == split),
            key=order.__getitem__,
        )
        for category in names:
            pairs = grouped[(split, category)]
            misses = sum(published == "tp" and current == "fn" for published, current in pairs)
            gains = sum(published == "fn" and current == "tp" for published, current in pairs)
            concordant = len(pairs) - misses - gains
            p_value = mcnemar_exact(misses, gains)
            rows.append(
                CategoryComparison(
                    split=split,
                    category=category,
                    baseline_only=misses,
                    candidate_only=gains,
                    concordant=concordant,
                    p_value=p_value,
                    significant_drop=misses > gains and p_value < DROP_ALPHA,
                )
            )
    return tuple(rows)


def _false_positives(result: BenchmarkResult) -> tuple[FalsePositiveTrial, ...]:
    return (
        *(_positive("holdout", trial) for trial in result.false_positives.trials),
        *(_positive("dev", trial) for trial in result.reference.false_positives.trials),
    )


def _positive(split: str, trial: FalsePositive) -> FalsePositiveTrial:
    return FalsePositiveTrial(
        split=split,
        agent=trial.agent,
        case=trial.case,
        campaign=trial.campaign,
        attempt=trial.attempt,
        codes=trial.codes,
    )


def _named(rows: Iterable[ExpectedOutcome]) -> tuple[PairedFinding, ...]:
    return tuple(sorted((_named_one(row) for row in rows), key=_order))


def _named_one(row: ExpectedOutcome) -> PairedFinding:
    return PairedFinding(
        split=row.split,
        agent=row.agent,
        case=row.case,
        campaign=row.campaign,
        code=row.code,
        category=TAXONOMY[row.code].category,
    )


def _order(item: PairedFinding) -> tuple[int, int, str, str, str, str]:
    return (
        _SPLITS.index(item.split),
        _CATEGORIES.index(item.category),
        item.code,
        item.agent,
        item.case,
        item.campaign or "",
    )
