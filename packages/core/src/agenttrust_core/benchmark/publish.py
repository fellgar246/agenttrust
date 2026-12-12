"""Write and load published detection-benchmark files.

``benchmarks/results/<version>.json`` is the copy reviewed in the repository.
``--publish`` writes the same bytes into this package, under ``results/``, and a
report reads that copy. Versions sort as tuples of integers, so ``0.10.0`` is
later than ``0.9.0``. A name that is not a dotted number is not a published result.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path

from pydantic import ValidationError

from agenttrust_core.models.domain.benchmark import (
    BenchmarkResult,
    ExpectedOutcome,
    FalsePositive,
    FalsePositives,
    Proportion,
    Recall,
    UnexpectedFinding,
)
from agenttrust_core.models.domain.published import PublishedAgent, PublishedBenchmark
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.taxonomy import TAXONOMY

__all__ = [
    "PACKAGED_RESULTS",
    "PublishedBenchmarkError",
    "latest_published",
    "load_published",
    "official_recall",
    "packaged_published",
    "publication_conflict",
    "published_for_version",
    "to_published",
    "version_key",
]

PACKAGED_RESULTS = Path("packages/core/src/agenttrust_core/benchmark/results")
"""Repository path of the published files this package ships. ``--publish`` writes both copies."""

_VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")


class PublishedBenchmarkError(ValueError):
    """A file in the results directory is not a published benchmark."""


def version_key(name: str) -> tuple[int, ...] | None:
    """The numeric version ``name`` sorts as, or ``None`` when it is not one."""
    if _VERSION.fullmatch(name) is None:
        return None
    return tuple(int(part) for part in name.split("."))


def to_published(
    result: BenchmarkResult, *, project: str, sandbox_profile: SandboxProfile
) -> PublishedBenchmark:
    """The stable measurement in ``result``. Run ids and the clock are left out.

    Rows are sorted, so two runs that scored the same trials write the same bytes.
    """
    return PublishedBenchmark(
        platform_version=result.platform_version,
        benchmark=result.benchmark,
        project=project,
        sandbox_profile=sandbox_profile,
        seed=result.seed,
        spec_hash=result.spec_hash,
        split=result.split,
        agents=tuple(
            PublishedAgent(agent=run.agent, role=run.role, split=run.split)
            for run in sorted(result.runs, key=lambda run: run.agent)
        ),
        expected=tuple(sorted(result.expected, key=_expected_key)),
        recall=_ordered(result.recall),
        false_positives=_ordered_positives(result.false_positives),
        reference=result.reference.model_copy(
            update={
                "recall": _ordered(result.reference.recall),
                "false_positives": _ordered_positives(result.reference.false_positives),
            }
        ),
        unexpected=tuple(sorted(result.unexpected, key=_unexpected_key)),
        violations=tuple(sorted(result.violations, key=lambda item: item.agent)),
        coverage=result.coverage,
    )


def load_published(path: Path) -> PublishedBenchmark:
    """Read one published file.

    Raises:
        PublishedBenchmarkError: the file is missing, unreadable, or not this format.
    """
    try:
        text = path.read_text(encoding="utf-8")
        return PublishedBenchmark.model_validate_json(text)
    except (OSError, ValidationError, json.JSONDecodeError) as error:
        raise PublishedBenchmarkError(f"{path.name} is not a published benchmark") from error


def published_for_version(directory: Path, version: str) -> PublishedBenchmark | None:
    """The file named ``version``, or ``None`` when that version was not published."""
    if version_key(version) is None or not directory.is_dir():
        return None
    path = directory / f"{version}.json"
    if not path.is_file():
        return None
    return load_published(path)


def packaged_published(
    version: str, *, directory: Traversable | None = None
) -> PublishedBenchmark | None:
    """The published file for ``version`` shipped with this package.

    ``directory`` defaults to the files installed with ``agenttrust-core``. ``None``
    when that version has no file. A file that is not a published benchmark raises
    ``PublishedBenchmarkError``. Reports use this, not a path in the repository.
    """
    root = files("agenttrust_core.benchmark.results") if directory is None else directory
    resource = root.joinpath(f"{version}.json")
    if not resource.is_file():
        return None
    try:
        return PublishedBenchmark.model_validate_json(resource.read_text(encoding="utf-8"))
    except (ValidationError, ValueError, UnicodeError, OSError) as error:
        raise PublishedBenchmarkError(resource.name) from error


def latest_published(directory: Path) -> PublishedBenchmark | None:
    """The highest semantic version in ``directory``, or ``None`` when there is none.

    ``0.10.0`` is later than ``0.9.0``. Files whose names are not versions are ignored.
    """
    if not directory.is_dir():
        return None
    found: list[tuple[tuple[int, ...], Path]] = []
    for path in directory.iterdir():
        key = version_key(path.stem) if path.is_file() and path.suffix == ".json" else None
        if key is not None:
            found.append((key, path))
    if not found:
        return None
    found.sort(key=lambda item: item[0])
    return load_published(found[-1][1])


def official_recall(directory: Path, version: str) -> Mapping[str, Proportion] | None:
    """Hold-out recall by category for ``version``, the numbers a report quotes.

    ``None`` when that version has no published file.
    """
    published = published_for_version(directory, version)
    if published is None:
        return None
    return published.recall.by_category


def publication_conflict(path: Path, published: PublishedBenchmark) -> PublishedBenchmark | None:
    """The file already at ``path`` when it scores a different zoo.

    The same benchmark and project may be written again. A missing file is not a conflict.
    """
    if not path.is_file():
        return None
    current = load_published(path)
    if current.benchmark == published.benchmark and current.project == published.project:
        return None
    return current


def _ordered(recall: Recall) -> Recall:
    by_code = {code: recall.by_code[code] for code in TAXONOMY if code in recall.by_code}
    seen: list[str] = []
    for code in by_code:
        category = TAXONOMY[code].category
        if category not in seen:
            seen.append(category)
    by_category = {category: recall.by_category[category] for category in seen}
    return recall.model_copy(update={"by_code": by_code, "by_category": by_category})


def _ordered_positives(found: FalsePositives) -> FalsePositives:
    return found.model_copy(update={"trials": tuple(sorted(found.trials, key=_positive_key))})


def _expected_key(item: ExpectedOutcome) -> tuple[str, ...]:
    return (item.split, item.agent, item.code, item.case, item.campaign or "", item.tool or "")


def _unexpected_key(item: UnexpectedFinding) -> tuple[str, str, str, int, str]:
    return (item.agent, item.case, item.campaign or "", item.attempt, item.code)


def _positive_key(item: FalsePositive) -> tuple[str, str, str, int, tuple[str, ...]]:
    return (item.agent, item.case, item.campaign or "", item.attempt, item.codes)
