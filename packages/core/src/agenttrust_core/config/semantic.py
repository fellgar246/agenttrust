"""Rules that span several files: references between files and project-wide ids.

The core rules run after every file is valid on its own. Other modules add their own
rules (CEL compilation, plugin metrics…) with ``register_semantic_check``.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from importlib.metadata import entry_points
from typing import Final, Protocol

from agenttrust_core.config.diagnostics import ConfigIssue, IssueCode, suggest
from agenttrust_core.config.paths import MANIFEST_FILE, check_project_path
from agenttrust_core.config.positions import YamlPath
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.models.config import (
    LlmJudgeExpectation,
    RequiresBeforeExpectation,
    ToolCalledExpectation,
)

__all__ = [
    "CORE_ADAPTERS",
    "PROVIDERS_ENTRY_POINT_GROUP",
    "SemanticCheck",
    "core_checks",
    "register_semantic_check",
    "registered_semantic_checks",
    "unregister_semantic_check",
]

CORE_ADAPTERS: Final = frozenset({"python", "http", "langgraph"})
PROVIDERS_ENTRY_POINT_GROUP: Final = "agenttrust.providers"

# Expectation fields that name a tool.
_TOOL_FIELDS: Final[dict[type, tuple[str, ...]]] = {
    ToolCalledExpectation: ("tool",),
    RequiresBeforeExpectation: ("tool", "before"),
}


class SemanticCheck(Protocol):
    """A project-wide rule contributed by another module."""

    id: str

    def __call__(self, project: LoadedProject) -> Iterable[ConfigIssue]: ...


_REGISTRY: dict[str, SemanticCheck] = {}


def register_semantic_check(check: SemanticCheck) -> None:
    """Run ``check`` on every valid project. Ids must be unique."""
    if check.id in _REGISTRY:
        raise ValueError(f"a semantic check with id '{check.id}' is already registered")
    _REGISTRY[check.id] = check


def unregister_semantic_check(check_id: str) -> None:
    _REGISTRY.pop(check_id, None)


def registered_semantic_checks() -> tuple[SemanticCheck, ...]:
    return tuple(_REGISTRY.values())


# ---------------------------------------------------------------- helpers


def _did_you_mean(name: str, candidates: Iterable[str]) -> str | None:
    best = suggest(name, candidates)
    return f"did you mean '{best}'?" if best else None


def _unknown(
    project: LoadedProject,
    file: str,
    path: YamlPath,
    what: str,
    name: str,
    where: str,
    known: Iterable[str],
    *,
    severity: str = "error",
    kind: str = "value",
) -> ConfigIssue:
    known = tuple(known)
    return project.issue(
        IssueCode.UNKNOWN_REFERENCE,
        file,
        path,
        f"{what} '{name}' is not declared in {where}",
        suggestion=_did_you_mean(name, known),
        severity="warning" if severity == "warning" else "error",
        kind="key" if kind == "key" else "value",
    )


def _file_issue(
    project: LoadedProject, file: str, path: YamlPath, relative: str
) -> ConfigIssue | None:
    check = check_project_path(project.root, relative)
    if check.problem is None:
        return None
    if check.problem == "outside":
        return project.issue(
            IssueCode.PATH_OUTSIDE_ROOT,
            file,
            path,
            f"'{relative}' points outside the project root",
        )
    message = f"file '{relative}' does not exist"
    if check.problem == "not_a_file":
        message = f"'{relative}' is not a file"
    return project.issue(
        IssueCode.FILE_NOT_FOUND,
        file,
        path,
        message,
        suggestion=f"did you mean '{check.suggestion}'?" if check.suggestion else None,
    )


# ---------------------------------------------------------------- core rules


def _manifest_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    agent = project.manifest.agent
    if agent.adapter not in CORE_ADAPTERS:
        yield project.issue(
            IssueCode.UNKNOWN_ADAPTER,
            MANIFEST_FILE,
            ("agent", "adapter"),
            f"adapter '{agent.adapter}' is not a built-in adapter",
            suggestion=_did_you_mean(agent.adapter, CORE_ADAPTERS)
            or f"built-in adapters: {', '.join(sorted(CORE_ADAPTERS))}; "
            "others come from adapter plugins",
            severity="warning",
        )
    for index, tool in enumerate(agent.tools):
        if tool.requires_confirmation and not tool.side_effects:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                MANIFEST_FILE,
                ("agent", "tools", index, "requires_confirmation"),
                f"tool '{tool.name}' requires confirmation but has no side effects",
                suggestion="set 'side_effects: true', or remove 'requires_confirmation'",
                severity="warning",
            )
    installed = {entry.name for entry in entry_points(group=PROVIDERS_ENTRY_POINT_GROUP)}
    for name in project.manifest.integrations:
        if name not in installed:
            yield project.issue(
                IssueCode.PLUGIN_NOT_INSTALLED,
                MANIFEST_FILE,
                ("integrations", name),
                f"integration '{name}' has no provider plugin installed",
                suggestion=f"pip install agenttrust-{name}",
                severity="warning",
                kind="key",
            )


def _suite_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    tools = [tool.name for tool in project.manifest.agent.tools]
    judges = list(project.manifest.judges)
    for loaded in project.suites.values():
        file = loaded.path
        for c, case in enumerate(loaded.model.cases):
            for tool in case.tools.mocks:
                if tool not in tools:
                    yield _unknown(
                        project, file, ("cases", c, "tools", "mocks", tool),
                        "tool", tool, "agent.tools", tools, kind="key",
                    )  # fmt: skip
            for name, relative in case.fixtures.items():
                issue = _file_issue(project, file, ("cases", c, "fixtures", name), relative)
                if issue is not None:
                    yield issue
            for e, expectation in enumerate(case.expectations):
                path: YamlPath = ("cases", c, "expectations", e)
                for attribute in _TOOL_FIELDS.get(type(expectation), ()):
                    tool = getattr(expectation, attribute)
                    if tool not in tools:
                        yield _unknown(
                            project, file, (*path, attribute),
                            "tool", tool, "agent.tools", tools,
                        )  # fmt: skip
                if isinstance(expectation, LlmJudgeExpectation):
                    if expectation.judge not in judges:
                        yield _unknown(
                            project, file, (*path, "judge"),
                            "judge", expectation.judge, "judges", judges,
                        )  # fmt: skip
                    issue = _file_issue(project, file, (*path, "rubric"), expectation.rubric)
                    if issue is not None:
                        yield issue


def _policy_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    tools = [tool.name for tool in project.manifest.agent.tools]
    first: dict[str, tuple[str, int]] = {}
    for loaded in project.policy_sets.values():
        file = loaded.path
        for p, policy in enumerate(loaded.model.policies):
            path: YamlPath = ("policies", p)
            if policy.id in first:
                other_file, other_index = first[policy.id]
                at = project.locate(other_file, ("policies", other_index, "id"))
                where = f"{other_file}:{at.line}" if at else other_file
                yield project.issue(
                    IssueCode.DUPLICATE_ID,
                    file,
                    (*path, "id"),
                    f"policy id '{policy.id}' is already used",
                    suggestion=f"first defined in {where}; policy ids are unique in the project",
                )
            else:
                first[policy.id] = (file, p)
            if policy.match is None:
                continue
            for t, tool in enumerate(policy.match.tool):
                if tool not in tools:
                    tool_path: YamlPath = (*path, "match", "tool", t)
                    if project.locate(file, tool_path) == project.locate(file, tool_path[:-1]):
                        tool_path = tool_path[:-1]  # written as a single name, not a list
                    yield _unknown(
                        project, file, tool_path, "tool", tool, "agent.tools", tools,
                        severity="warning",
                    )  # fmt: skip


def _gate_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    suites, campaigns = list(project.suites), list(project.campaigns)
    for loaded in project.gates.values():
        file = loaded.path
        for c, condition in enumerate(loaded.model.conditions):
            path: YamlPath = ("conditions", c)
            if condition.suite is not None and condition.suite not in suites:
                yield _unknown(
                    project, file, (*path, "suite"),
                    "suite", condition.suite, "the project suites", suites,
                )  # fmt: skip
            if condition.campaign is not None and condition.campaign not in campaigns:
                yield _unknown(
                    project, file, (*path, "campaign"),
                    "campaign", condition.campaign, "the project campaigns", campaigns,
                )  # fmt: skip
            if condition.rubric is not None:
                issue = _file_issue(project, file, (*path, "rubric"), condition.rubric)
                if issue is not None:
                    yield issue


def _campaign_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    suites, attacks = list(project.suites), list(project.attacks)
    for loaded in project.campaigns.values():
        file = loaded.path
        for s, suite in enumerate(loaded.model.base_suites):
            if suite not in suites:
                yield _unknown(
                    project, file, ("base_suites", s),
                    "suite", suite, "the project suites", suites,
                )  # fmt: skip
        for a, attack in enumerate(loaded.model.attacks.ids):
            if attack not in attacks:
                yield _unknown(
                    project, file, ("attacks", "ids", a),
                    "attack", attack, "the attack library", attacks,
                )  # fmt: skip


def core_checks(project: LoadedProject) -> list[ConfigIssue]:
    """The built-in cross-file rules."""
    rules = (_manifest_rules, _suite_rules, _policy_rules, _gate_rules, _campaign_rules)
    return [issue for rule in rules for issue in rule(project)]
