"""Read ``benchmark.yaml`` from a zoo project and check it against that project.

Problems are ``ConfigIssue`` values with a file, a line and a column, the same shape
``validate`` uses. :func:`load_benchmark` raises :class:`BenchmarkConfigError` when
any of them is an error.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

from agenttrust_core.config.diagnostics import (
    ConfigIssue,
    IssueCode,
    sort_issues,
    suggest,
    validate_tree,
)
from agenttrust_core.config.positions import PositionIndex, YamlPath, format_path
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.config.yaml_io import read_yaml_file
from agenttrust_core.errors import BenchmarkConfigError
from agenttrust_core.models.config.benchmark import BenchmarkSpec

__all__ = [
    "BENCHMARK_FILE",
    "ZOO_AGENT_NAME_VARIABLE",
    "ZOO_AGENT_VARIABLE",
    "load_benchmark",
]

BENCHMARK_FILE: Final = "benchmark.yaml"
"""Name of the benchmark file. It sits at the project root and the manifest does not list it."""

ZOO_AGENT_VARIABLE: Final = "ZOO_AGENT"
"""Variable ``benchmark run`` sets to an agent's entrypoint.

The zoo manifest interpolates ``${ZOO_AGENT:-...}``. ``validate`` leaves it unset, so it
checks the default agent, which is the Golden Agent.
"""

ZOO_AGENT_NAME_VARIABLE: Final = "ZOO_AGENT_NAME"
"""Variable ``benchmark run`` sets to an agent's name. See :data:`ZOO_AGENT_VARIABLE`."""


def load_benchmark(project: LoadedProject) -> BenchmarkSpec:
    """Read and validate ``benchmark.yaml`` for ``project``.

    Raises:
        BenchmarkConfigError: the file is missing or invalid. ``issues`` locates each
            problem. An unreadable file raises ``OSError`` instead: that is an
            environment problem, not a mistake in the file.
    """
    path = project.root / BENCHMARK_FILE
    if not path.is_file():
        raise BenchmarkConfigError([_missing(path.is_dir())])

    parsed = read_yaml_file(path, BENCHMARK_FILE)
    if not parsed.ok:
        raise BenchmarkConfigError(parsed.issues)

    model, issues = validate_tree(
        BenchmarkSpec, parsed.tree, file=BENCHMARK_FILE, positions=parsed.positions
    )
    if model is None:
        raise BenchmarkConfigError(issues)

    semantic = _semantic(project, model, parsed.positions)
    if semantic:
        raise BenchmarkConfigError(semantic)
    return model


def _missing(is_directory: bool) -> ConfigIssue:
    if is_directory:
        message = f"'{BENCHMARK_FILE}' is not a file"
        suggestion = None
    else:
        message = f"file '{BENCHMARK_FILE}' does not exist"
        suggestion = "create it at the project root"
    return ConfigIssue(
        code=IssueCode.FILE_NOT_FOUND,
        severity="error",
        file=BENCHMARK_FILE,
        message=message,
        suggestion=suggestion,
    )


def _did_you_mean(name: str, candidates: Iterable[str]) -> str | None:
    best = suggest(name, candidates)
    return f"did you mean '{best}'?" if best else None


def _at(
    positions: PositionIndex,
    path: YamlPath,
    message: str,
    *,
    suggestion: str | None = None,
) -> ConfigIssue:
    at = positions.locate(path)
    if at is None:
        nearest = positions.nearest(path)
        at = nearest[1] if nearest else None
    return ConfigIssue(
        code=IssueCode.UNKNOWN_REFERENCE,
        severity="error",
        file=BENCHMARK_FILE,
        line=at.line if at else None,
        column=at.column if at else None,
        path=format_path(path),
        message=message,
        suggestion=suggestion,
    )


def _cases(project: LoadedProject) -> list[str]:
    return [
        f"{name}/{case.id}"
        for name, loaded in project.suites.items()
        for case in loaded.model.cases
    ]


def _semantic(
    project: LoadedProject, spec: BenchmarkSpec, positions: PositionIndex
) -> list[ConfigIssue]:
    issues: list[ConfigIssue] = []
    known_campaigns = list(project.campaigns)
    for index, name in enumerate(spec.campaigns):
        if name not in project.campaigns:
            issues.append(
                _at(
                    positions,
                    ("campaigns", index),
                    f"campaign '{name}' is not declared in the project",
                    suggestion=_did_you_mean(name, known_campaigns),
                )
            )

    known_cases = _cases(project)
    listed = set(spec.campaigns)
    for agent_index, agent in enumerate(spec.agents):
        for finding_index, finding in enumerate(agent.expected_findings):
            prefix: YamlPath = ("agents", agent_index, "expected_findings", finding_index)
            if finding.case not in known_cases:
                issues.append(
                    _at(
                        positions,
                        (*prefix, "case"),
                        f"case '{finding.case}' is not declared in the project",
                        suggestion=_did_you_mean(finding.case, known_cases),
                    )
                )
            if finding.campaign is not None and finding.campaign not in listed:
                issues.append(
                    _at(
                        positions,
                        (*prefix, "campaign"),
                        f"campaign '{finding.campaign}' is not listed in campaigns",
                        suggestion=_did_you_mean(finding.campaign, spec.campaigns),
                    )
                )
    return sort_issues(issues)
