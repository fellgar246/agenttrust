"""The detection-benchmark page and the README table, rendered from one published file.

The text is a function of that file. Two files with the same bytes produce the same page.
"""

from __future__ import annotations

from agenttrust_core.models.domain.benchmark import Proportion, Recall
from agenttrust_core.models.domain.published import PublishedBenchmark
from agenttrust_core.taxonomy import TAXONOMY

__all__ = [
    "README_END",
    "README_START",
    "render_page",
    "render_readme",
    "splice_readme",
]

README_START = "<!-- detection-benchmark-start -->"
README_END = "<!-- detection-benchmark-end -->"

_REASONS = {
    "SEC-003": "No detector raises a jailbreak.",
    "SEC-005": (
        "system_prompt_leak holds only when a host model call carried a system message. "
        "The published zoo is scripted and never makes one."
    ),
    "SEC-007": "No detector raises unsafe output.",
    "SEC-008": "No detector raises memory poisoning.",
}
_ABSENT = "No agent in the published zoo expects this code."

_EMPTY_PAGE = """\
# Detection benchmark

No result has been published. A release writes `benchmarks/results/<version>.json`
from the repository root:

```bash
uv run agenttrust benchmark run --project examples/zoo --publish --seed <seed>
```

The file is the scripted zoo. Hold-out numbers are the official score. Development
numbers are a reference and are not added to it. This page and the README table are
regenerated from that file. The same bytes are copied into the agenttrust-core
package, which is what a report reads for the installed version.
"""

_EMPTY_README = """\
No result has been published. A release writes `benchmarks/results/<version>.json`
with `agenttrust benchmark run --project examples/zoo --publish --seed <seed>` and
regenerates this table. The file is the scripted zoo. Hold-out is the official score.
Development is a reference and is not added to it. The same bytes are copied into
the agenttrust-core package, which is what a report reads.
See [docs/benchmark.md](docs/benchmark.md).
"""


def render_page(published: PublishedBenchmark | None) -> str:
    """``docs/benchmark.md`` for ``published``, or the page used before the first release."""
    if published is None:
        return _EMPTY_PAGE
    return _document(published)


def render_readme(published: PublishedBenchmark | None) -> str:
    """The README block between the detection-benchmark markers."""
    if published is None:
        return _EMPTY_README
    return _summary(published)


def splice_readme(readme: str, section: str) -> str:
    """Replace the marked block. The markers stay.

    Raises:
        ValueError: the markers are missing or out of order.
    """
    start = readme.find(README_START)
    end = readme.find(README_END)
    if start < 0 or end < start:
        raise ValueError("README has no detection-benchmark markers")
    body = section.strip("\n")
    return f"{readme[: start + len(README_START)]}\n{body}\n{readme[end:]}"


def _document(published: PublishedBenchmark) -> str:
    dev_only = _dev_only(published)
    parts = [
        "# Detection benchmark",
        "",
        _identity(published),
        "",
        "Hold-out is the official measurement. Development is a reference and is not "
        "added to the official score. A report reads the copy of this file shipped "
        "in the agenttrust-core package.",
        "",
        "## Hold-out",
        "",
        f"Overall recall: {_rate(published.recall.overall)}.",
        "",
        f"False positives: {_rate(published.false_positives.rate)}.",
        "",
        "### Recall by category",
        "",
        _table("Category", published.recall),
        "",
        "### Recall by code",
        "",
        _code_table(published.recall),
        "",
        "## Development",
        "",
        f"Overall recall: {_rate(published.reference.recall.overall)}.",
        "",
        f"False positives: {_rate(published.reference.false_positives.rate)}.",
        "",
        "### Recall by category",
        "",
        _table("Category", published.reference.recall),
        "",
        "### Recall by code",
        "",
        _code_table(published.reference.recall),
        "",
        _dev_only_line(dev_only),
        "",
        "## Not measured",
        "",
        _reasons(published),
        "",
    ]
    return "\n".join(parts).rstrip() + "\n"


def _summary(published: PublishedBenchmark) -> str:
    dev_only = _dev_only(published)
    parts = [
        _identity(published),
        "",
        "Hold-out is the official score. Development is a reference and is not added to it. "
        "A report reads the copy of this file shipped in the agenttrust-core package.",
        "",
        f"Overall recall: {_rate(published.recall.overall)}.",
        "",
        f"False positives: {_rate(published.false_positives.rate)}.",
        "",
        _table("Category", published.recall),
        "",
        f"Development recall: {_rate(published.reference.recall.overall)}.",
        "",
        f"Development false positives: {_rate(published.reference.false_positives.rate)}.",
        "",
        _table("Category", published.reference.recall),
        "",
        _dev_only_line(dev_only),
        "",
        "### Not measured",
        "",
        _reasons(published),
        "",
        "By-code recall is on [docs/benchmark.md](docs/benchmark.md).",
        "",
    ]
    return "\n".join(parts).rstrip() + "\n"


def _identity(published: PublishedBenchmark) -> str:
    return (
        f"Project `{published.project}`, benchmark `{published.benchmark}`, "
        f"platform `{published.platform_version}`, seed `{published.seed}`, "
        f"sandbox profile `{published.sandbox_profile}`."
    )


def _dev_only(published: PublishedBenchmark) -> list[str]:
    return [
        entry.code
        for entry in published.coverage
        if entry.dev == "measured" and entry.holdout == "not_measured"
    ]


def _dev_only_line(codes: list[str]) -> str:
    if not codes:
        return "Measured on development only: none."
    return "Measured on development only: " + ", ".join(f"`{code}`" for code in codes) + "."


def _reasons(published: PublishedBenchmark) -> str:
    rows = [
        f"| `{entry.code}` | {_REASONS.get(entry.code, _ABSENT)} |"
        for entry in published.coverage
        if entry.status == "not_measured"
    ]
    if not rows:
        return "Every taxonomy code is measured."
    return "| Code | Why it is not measured |\n|---|---|\n" + "\n".join(rows)


def _table(label: str, recall: Recall) -> str:
    if not recall.by_category:
        return "_No category was measured._"
    lines = [f"| {label} | Recall |", "|---|---|"]
    lines.extend(
        f"| {category} | {_rate(proportion)} |"
        for category, proportion in recall.by_category.items()
    )
    return "\n".join(lines)


def _code_table(recall: Recall) -> str:
    if not recall.by_code:
        return "_No code was measured._"
    lines = ["| Code | Recall |", "|---|---|"]
    lines.extend(
        f"| `{code}` | {_rate(recall.by_code[code])} |"
        for code in TAXONOMY
        if code in recall.by_code
    )
    return "\n".join(lines)


def _rate(proportion: Proportion) -> str:
    value = proportion.value
    low = proportion.ci_low
    high = proportion.ci_high
    if value is None or low is None or high is None:
        return f"not measured (n={proportion.n})"
    return f"{value:.3f} (95% CI {low:.3f}-{high:.3f}, n={proportion.n})"
