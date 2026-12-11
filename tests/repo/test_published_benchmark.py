"""The committed benchmark page and README table match the latest published file."""

from __future__ import annotations

from pathlib import Path

from agenttrust_core.benchmark.page import render_page, render_readme, splice_readme
from agenttrust_core.benchmark.publish import latest_published

REPO = Path(__file__).resolve().parents[2]
RESULTS = REPO / "benchmarks" / "results"


def test_the_page_and_the_readme_match_the_latest_published_file() -> None:
    published = latest_published(RESULTS)
    page = (REPO / "docs" / "benchmark.md").read_text(encoding="utf-8")
    readme = (REPO / "README.md").read_text(encoding="utf-8")

    assert page == render_page(published)
    assert splice_readme(readme, render_readme(published)) == readme


def test_the_pre_commit_hook_scans_published_results() -> None:
    config = (REPO / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    assert "uv run --frozen agenttrust scan benchmarks/results" in config
