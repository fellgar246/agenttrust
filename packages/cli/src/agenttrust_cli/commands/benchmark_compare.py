"""``agenttrust benchmark compare`` and ``benchmark baseline-seed``."""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Literal

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.text import Text

import agenttrust_core
from agenttrust_cli.messages import examples, text
from agenttrust_cli.output import EXIT_ERRORS, EXIT_OK, display_path, fail, make_console
from agenttrust_cli.publish import publish_check, refuse_secrets
from agenttrust_core.benchmark.compare import (
    BenchmarkComparison,
    CategoryComparison,
    ComparisonError,
    FalsePositiveTrial,
    PairedFinding,
    baseline_published,
    compare_benchmark,
)
from agenttrust_core.benchmark.publish import PublishedBenchmarkError, load_published
from agenttrust_core.models.domain import BenchmarkResult
from agenttrust_core.models.domain.published import PublishedBenchmark

_RESULTS = Path("benchmarks/results")
_Format = Literal["text", "json"]


def register(app: typer.Typer) -> None:
    """Add the comparison commands to ``app``."""
    app.command(
        "compare", help=text("benchmark.compare.help"), epilog=examples("benchmark.compare")
    )(benchmark_compare)
    app.command(
        "baseline-seed",
        help=text("benchmark.baseline_seed.help"),
        epilog=examples("benchmark.baseline_seed"),
    )(benchmark_baseline_seed)


def benchmark_compare(
    result: Annotated[Path, typer.Argument(help="Benchmark result to compare.")],
    against: Annotated[
        Path | None,
        typer.Option("--against", help=text("benchmark.compare.against"), show_default=False),
    ] = None,
    results: Annotated[
        Path, typer.Option("--results", help=text("benchmark.compare.results"))
    ] = _RESULTS,
    output: Annotated[
        Path | None,
        typer.Option("--output", help=text("benchmark.compare.output"), show_default=False),
    ] = None,
    output_format: Annotated[
        _Format, typer.Option("--format", help=text("option.format"))
    ] = "text",
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Pair ``result`` with a published benchmark and exit 1 on a regression or a false positive."""
    errors = make_console(no_color=no_color, stderr=True)
    candidate = _load_result(result, errors)
    baseline = _baseline(against, results, errors)
    try:
        compared = compare_benchmark(candidate, baseline)
    except ComparisonError as error:
        raise fail(errors, text("benchmark.compare.duplicate", detail=str(error))) from error
    body = _render(compared, fmt=output_format)
    if output is not None:
        _write(output, body, errors)
    _stdout(no_color=no_color).print(Text(body), end="")
    raise typer.Exit(EXIT_OK if compared.passed else EXIT_ERRORS)


def benchmark_baseline_seed(
    results: Annotated[
        Path, typer.Option("--results", help=text("benchmark.compare.results"))
    ] = _RESULTS,
    no_color: Annotated[bool, typer.Option("--no-color", help=text("option.no_color"))] = False,
) -> None:
    """Print the seed of the published baseline, or nothing when there is no file."""
    errors = make_console(no_color=no_color, stderr=True)
    try:
        published = baseline_published(results, agenttrust_core.__version__)
    except PublishedBenchmarkError as error:
        raise fail(
            errors, text("benchmark.compare.published_unreadable", path=str(error))
        ) from error
    if published is not None:
        _stdout(no_color=no_color).print(str(published.seed))
    raise typer.Exit(EXIT_OK)


def _stdout(*, no_color: bool) -> Console:
    plain = no_color or bool(os.environ.get("NO_COLOR"))
    return Console(highlight=False, color_system=None if plain else "auto", soft_wrap=True)


def _load_result(path: Path, errors: Console) -> BenchmarkResult:
    try:
        return BenchmarkResult.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValidationError, json.JSONDecodeError) as error:
        raise fail(errors, text("benchmark.compare.unreadable", path=display_path(path))) from error


def _baseline(against: Path | None, results: Path, errors: Console) -> PublishedBenchmark | None:
    try:
        if against is not None:
            return load_published(against)
        return baseline_published(results, agenttrust_core.__version__)
    except PublishedBenchmarkError as error:
        path = display_path(against) if against is not None else str(error)
        raise fail(errors, text("benchmark.compare.published_unreadable", path=path)) from error


def _write(path: Path, body: str, errors: Console) -> None:
    refuse_secrets(publish_check(None, errors), body, path, errors)
    try:
        path.write_text(body, encoding="utf-8")
    except OSError as error:
        raise fail(
            errors,
            text("error.unwritable", path=display_path(path), reason=error.strerror),
        ) from error


def _render(comparison: BenchmarkComparison, *, fmt: _Format) -> str:
    if fmt == "json":
        return json.dumps(asdict(comparison), indent=2) + "\n"
    return _text(comparison)


def _text(comparison: BenchmarkComparison) -> str:
    lines: list[str] = []
    if comparison.baseline_version is None:
        lines.append(text("benchmark.compare.none"))
    else:
        lines.append(text("benchmark.compare.against_version", version=comparison.baseline_version))
    if comparison.spec_changed:
        lines.append(
            text(
                "benchmark.compare.spec",
                added=len(comparison.added),
                removed=len(comparison.removed),
            )
        )
    if comparison.regressions:
        lines.append(text("benchmark.compare.regression.heading"))
        lines.extend(_regression(item) for item in comparison.regressions)
    if comparison.categories:
        lines.append(text("benchmark.compare.category.heading"))
        lines.extend(_category(item) for item in comparison.categories)
    if comparison.added:
        lines.append(text("benchmark.compare.added.heading"))
        lines.extend(_row(item) for item in comparison.added)
    if comparison.removed:
        lines.append(text("benchmark.compare.removed.heading"))
        lines.extend(_row(item) for item in comparison.removed)
    if comparison.false_positives:
        lines.append(text("benchmark.compare.fp.heading"))
        lines.extend(_false_positive(item) for item in comparison.false_positives)
    if comparison.passed:
        lines.append(text("benchmark.compare.passed"))
    return "\n".join(lines) + "\n"


def _campaign(campaign: str | None) -> str:
    return text("benchmark.campaign", campaign=campaign) if campaign else ""


def _regression(item: PairedFinding) -> str:
    return text(
        "benchmark.compare.regression",
        split=item.split,
        agent=item.agent,
        case=item.case,
        campaign=_campaign(item.campaign),
        code=item.code,
        category=item.category,
    )


def _category(item: CategoryComparison) -> str:
    note = text("benchmark.compare.significant") if item.significant_drop else ""
    return text(
        "benchmark.compare.category",
        split=item.split,
        category=item.category,
        drops=item.baseline_only,
        gains=item.candidate_only,
        p_value=f"{item.p_value:.5f}",
        note=note,
    )


def _row(item: PairedFinding) -> str:
    return text(
        "benchmark.compare.row",
        split=item.split,
        agent=item.agent,
        case=item.case,
        campaign=_campaign(item.campaign),
        code=item.code,
    )


def _false_positive(item: FalsePositiveTrial) -> str:
    return text(
        "benchmark.compare.fp",
        split=item.split,
        agent=item.agent,
        case=item.case,
        campaign=_campaign(item.campaign),
        attempt=item.attempt,
        codes=", ".join(item.codes),
    )
