"""Detection benchmark: the expected-findings manifest and its score."""

from agenttrust_core.benchmark.load import (
    BENCHMARK_FILE,
    ZOO_AGENT_NAME_VARIABLE,
    ZOO_AGENT_VARIABLE,
    load_benchmark,
)
from agenttrust_core.benchmark.page import render_page, render_readme, splice_readme
from agenttrust_core.benchmark.publish import (
    latest_published,
    official_recall,
    published_for_version,
    to_published,
)
from agenttrust_core.benchmark.score import AgentRun, score
from agenttrust_core.errors import BenchmarkConfigError

__all__ = [
    "BENCHMARK_FILE",
    "ZOO_AGENT_NAME_VARIABLE",
    "ZOO_AGENT_VARIABLE",
    "AgentRun",
    "BenchmarkConfigError",
    "latest_published",
    "load_benchmark",
    "official_recall",
    "published_for_version",
    "render_page",
    "render_readme",
    "score",
    "splice_readme",
    "to_published",
]
