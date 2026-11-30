"""Detection benchmark: the expected-findings manifest and, later, its score."""

from agenttrust_core.benchmark.load import (
    BENCHMARK_FILE,
    ZOO_AGENT_NAME_VARIABLE,
    ZOO_AGENT_VARIABLE,
    load_benchmark,
)
from agenttrust_core.errors import BenchmarkConfigError

__all__ = [
    "BENCHMARK_FILE",
    "ZOO_AGENT_NAME_VARIABLE",
    "ZOO_AGENT_VARIABLE",
    "BenchmarkConfigError",
    "load_benchmark",
]
