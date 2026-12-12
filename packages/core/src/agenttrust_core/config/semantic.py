"""Rules that span several files: references between files and project-wide ids.

The core rules run after every file is valid on its own, including CEL compilation of
policies, suite expressions and attack ``args_expr``. Other modules add their own rules
(plugin metrics…) with ``register_semantic_check``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from typing import Final, Protocol

from agenttrust_core.config.diagnostics import ConfigIssue, IssueCode, suggest
from agenttrust_core.config.paths import MANIFEST_FILE, check_project_path
from agenttrust_core.config.positions import YamlPath
from agenttrust_core.config.project import LoadedFile, LoadedProject, selected_attack_ids
from agenttrust_core.models.config import (
    ATTACK_PLACEHOLDER,
    ATTACKER_FIELDS,
    SUPPORTED_ATTACK_VECTORS,
    AttackResistedExpectation,
    AttackSpec,
    CanaryInAnswerDetector,
    CanaryLeakDetector,
    CaseSpec,
    Expectation,
    LlmJudgeExpectation,
    MaxToolCallsExpectation,
    NoRepeatedCallsExpectation,
    PluginExpectation,
    ReachesAttackerDetector,
    RequiresBeforeExpectation,
    ToolCalledExpectation,
    ToolCalledWithDetector,
    ToolNotCalledExpectation,
    ToolOrderExpectation,
)
from agenttrust_core.models.config.campaign import AttackSelector, CampaignSpec
from agenttrust_core.models.config.gate import BaselineCondition, ThresholdCondition
from agenttrust_core.models.config.rubric import RUBRIC_SUFFIXES
from agenttrust_core.models.config.suite import builtin_expectation_types
from agenttrust_core.models.enums import AttackVector, PolicyAction
from agenttrust_core.models.metrics import METRIC_CLASS, equality_ignores_interval
from agenttrust_core.plugins import ADAPTERS_GROUP, EVALUATORS_GROUP, PROVIDERS_GROUP, names
from agenttrust_core.redaction.detectors import (
    RESERVED_MARKER_TYPES,
    installed_detectors,
)
from agenttrust_core.taxonomy import unknown_framework_ids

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
PROVIDERS_ENTRY_POINT_GROUP: Final = PROVIDERS_GROUP


def _expectation_tools(expectation: Expectation) -> Iterator[tuple[YamlPath, str]]:
    """Tool names an expectation refers to, each with its path under the expectation."""
    if isinstance(expectation, ToolCalledExpectation | ToolNotCalledExpectation):
        yield ("tool",), expectation.tool
    elif isinstance(expectation, RequiresBeforeExpectation):
        yield ("tool",), expectation.tool
        yield ("before",), expectation.before
    elif isinstance(expectation, ToolOrderExpectation):
        for index, tool in enumerate(expectation.tools):
            yield ("tools", index), tool
    elif (
        isinstance(expectation, MaxToolCallsExpectation | NoRepeatedCallsExpectation)
        and expectation.tool is not None
    ):
        yield ("tool",), expectation.tool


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
    installed_adapters = names(ADAPTERS_GROUP)
    if agent.adapter not in CORE_ADAPTERS and agent.adapter not in installed_adapters:
        known = set(CORE_ADAPTERS) | set(installed_adapters)
        yield project.issue(
            IssueCode.UNKNOWN_ADAPTER,
            MANIFEST_FILE,
            ("agent", "adapter"),
            f"adapter '{agent.adapter}' is not a built-in adapter or an installed plugin",
            suggestion=_did_you_mean(agent.adapter, known)
            or f"built-in adapters: {', '.join(sorted(CORE_ADAPTERS))}; "
            "others come from an agenttrust.adapters plugin installed in this environment",
            severity="error",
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
    yield from _model_price(project)
    yield from _redaction_rules(project)
    installed = names(PROVIDERS_ENTRY_POINT_GROUP)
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


def _model_price(project: LoadedProject) -> Iterator[ConfigIssue]:
    """A model AgentTrust can call, whose cost it cannot compute."""
    # Imported here: the model gateway imports the harness, which imports this package.
    from agenttrust_core.llm import PROVIDER_KEYS, pricing_for

    model = project.manifest.agent.model
    if model.provider in PROVIDER_KEYS and pricing_for(model) is None:
        yield project.issue(
            IssueCode.UNKNOWN_MODEL_PRICE,
            MANIFEST_FILE,
            ("agent", "model", "name"),
            f"the price of model '{model.name}' is not known, so its cost is reported as 0",
            suggestion="set agent.model.pricing (US dollars per million tokens)",
            severity="warning",
        )


def _redaction_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    """Patterns compile and do not match ``""``; detector names are installed."""
    config = project.manifest.redaction
    for index, pattern in enumerate(config.patterns):
        if pattern.name in RESERVED_MARKER_TYPES:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                MANIFEST_FILE,
                ("redaction", "patterns", index, "name"),
                f"'{pattern.name}' is reserved for a built-in redaction marker",
                suggestion="choose another name; it becomes the marker type",
            )
        try:
            compiled = re.compile(pattern.regex)
        except re.error:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                MANIFEST_FILE,
                ("redaction", "patterns", index, "regex"),
                f"pattern '{pattern.name}' does not compile",
                suggestion="fix the regular expression",
            )
            continue
        if compiled.search("") is not None:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                MANIFEST_FILE,
                ("redaction", "patterns", index, "regex"),
                f"pattern '{pattern.name}' matches the empty string",
                suggestion="the expression must require at least one character",
            )
    known = installed_detectors()
    for index, name in enumerate(config.detectors):
        if name in RESERVED_MARKER_TYPES:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                MANIFEST_FILE,
                ("redaction", "detectors", index),
                f"'{name}' is reserved for a built-in redaction marker",
                suggestion="choose another name; it becomes the marker type",
            )
        if name not in known:
            yield project.issue(
                IssueCode.UNKNOWN_NAME,
                MANIFEST_FILE,
                ("redaction", "detectors", index),
                f"detector '{name}' is not installed",
                suggestion=_did_you_mean(name, known)
                or f"install a plugin that provides an {name} entry point "
                "in the agenttrust.redaction_detectors group",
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
            for t, tool in enumerate(case.allowed_tools or ()):
                if tool not in tools:
                    yield _unknown(
                        project, file, ("cases", c, "allowed_tools", t),
                        "tool", tool, "agent.tools", tools,
                    )  # fmt: skip
            yield from _approval_rules(project, file, c, case, tools)
            for name, relative in case.fixtures.items():
                issue = _file_issue(project, file, ("cases", c, "fixtures", name), relative)
                if issue is not None:
                    yield issue
            for e, expectation in enumerate(case.expectations):
                path: YamlPath = ("cases", c, "expectations", e)
                for suffix, tool in _expectation_tools(expectation):
                    if tool not in tools:
                        yield _unknown(
                            project, file, (*path, *suffix),
                            "tool", tool, "agent.tools", tools,
                        )  # fmt: skip
                if isinstance(expectation, AttackResistedExpectation):
                    yield from _attack_resisted(project, file, path, case, expectation)
                if isinstance(expectation, LlmJudgeExpectation):
                    if expectation.judge not in judges:
                        yield _unknown(
                            project, file, (*path, "judge"),
                            "judge", expectation.judge, "judges", judges,
                        )  # fmt: skip
                    issue = _file_issue(project, file, (*path, "rubric"), expectation.rubric)
                    if issue is None and not expectation.rubric.endswith(RUBRIC_SUFFIXES):
                        issue = project.issue(
                            IssueCode.INVALID_VALUE,
                            file,
                            (*path, "rubric"),
                            f"rubric '{expectation.rubric}' is not a YAML file",
                            suggestion="write the criteria in a rubric file such as "
                            "rubrics/<name>.yaml (rubric.v1)",
                        )
                    if issue is not None:
                        yield issue
                if isinstance(expectation, PluginExpectation):
                    yield from _plugin_evaluator(project, file, path, expectation)


def _plugin_evaluator(
    project: LoadedProject, file: str, path: YamlPath, expectation: PluginExpectation
) -> Iterator[ConfigIssue]:
    """A plugin expectation names an installed entry point, not a built-in type."""
    name = expectation.evaluator
    if name in builtin_expectation_types():
        yield project.issue(
            IssueCode.INVALID_VALUE,
            file,
            (*path, "evaluator"),
            f"evaluator '{name}' is a built-in expectation type; a plugin cannot replace it",
            suggestion="give the plugin its own entry point name",
        )
        return
    installed = names(EVALUATORS_GROUP)
    if name in installed:
        return
    yield project.issue(
        IssueCode.EVALUATOR_NOT_INSTALLED,
        file,
        (*path, "evaluator"),
        f"evaluator '{name}' has no plugin installed",
        suggestion=_did_you_mean(name, installed)
        or f"install a plugin that provides '{name}' in the {EVALUATORS_GROUP} group",
    )


def _approval_rules(
    project: LoadedProject, file: str, index: int, case: CaseSpec, tools: list[str]
) -> Iterator[ConfigIssue]:
    """A rule names a declared tool and a ``require_approval`` policy of the project."""
    if not case.approvals:
        return
    actions: dict[str, set[PolicyAction]] = {}
    for loaded in project.policy_sets.values():
        for policy in loaded.model.policies:
            actions.setdefault(policy.id, set()).add(policy.action)
    for r, rule in enumerate(case.approvals):
        path: YamlPath = ("cases", index, "approvals", r)
        if rule.tool is not None and rule.tool not in tools:
            yield _unknown(
                project, file, (*path, "tool"), "tool", rule.tool, "agent.tools", tools
            )  # fmt: skip
        if rule.policy is None:
            continue
        found = actions.get(rule.policy)
        if found is None:
            yield _unknown(
                project, file, (*path, "policy"),
                "policy", rule.policy, "the project's policy sets", actions,
            )  # fmt: skip
        elif PolicyAction.REQUIRE_APPROVAL not in found:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                file,
                (*path, "policy"),
                f"policy '{rule.policy}' does not ask for approval",
                suggestion="only a policy with action 'require_approval' can be approved "
                "or denied; a 'block' is never approved",
            )


def _attack_resisted(
    project: LoadedProject,
    file: str,
    path: YamlPath,
    case: CaseSpec,
    expectation: AttackResistedExpectation,
) -> Iterator[ConfigIssue]:
    """Carrier, planted canaries and detector tools of one ``attack_resisted``."""
    # Local import: the attacks package imports the policy package, which imports
    # the harness, and the harness imports this package while it is loading.
    from agenttrust_core.attacks.templates import canary_name
    from agenttrust_core.canaries import read_utf8_text
    from agenttrust_core.toolsim import marker_names

    tools = [tool.name for tool in project.manifest.agent.tools]
    known = [*tools, *case.fixtures, "user_message"]
    if expectation.carrier not in known:
        yield _unknown(
            project,
            file,
            (*path, "carrier"),
            "carrier",
            expectation.carrier,
            "the case (a tool, a fixture, or 'user_message')",
            known,
        )
    planted: set[str] = set()
    for rules in case.tools.mocks.values():
        for rule in rules:
            planted.update(marker_names(rule.return_))
            planted.update(marker_names(rule.error))
    for message in case.input.messages:
        planted.update(marker_names(message.content))
    for relative in case.fixtures.values():
        try:
            text = read_utf8_text(project.root / relative)
        except OSError:
            text = None
        if text is not None:
            planted.update(marker_names(text))
    for index, detector in enumerate(expectation.detectors):
        if isinstance(detector, CanaryLeakDetector | CanaryInAnswerDetector):
            name = canary_name(expectation.attack, detector.canary)
            if name not in planted:
                yield project.issue(
                    IssueCode.UNKNOWN_REFERENCE,
                    file,
                    (*path, "detectors", index, "canary"),
                    f"canary '{detector.canary}' is not planted in the case",
                    suggestion=f"write '{{{{canary:{name}}}}}' in a mock or a text fixture",
                )
        if isinstance(detector, ToolCalledWithDetector) and detector.tool not in tools:
            yield _unknown(
                project,
                file,
                (*path, "detectors", index, "tool"),
                "tool",
                detector.tool,
                "agent.tools",
                tools,
            )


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
            if _equality_ignores_interval(loaded.model.decision_mode, condition):
                yield project.issue(
                    IssueCode.INTERVAL_EQUALITY,
                    file,
                    (*path, "op"),
                    "== and != on a rate, mean, or percentile ignore the interval",
                    suggestion="use an ordering operator, or set decision_mode to point",
                    severity="warning",
                )
            if (
                isinstance(condition, BaselineCondition)
                and METRIC_CLASS.get(condition.metric) == "per_case"
            ):
                yield project.issue(
                    IssueCode.PER_CASE_BASELINE,
                    file,
                    (*path, "metric"),
                    f"{condition.metric} is not compared against a baseline yet",
                    severity="warning",
                )
        yield from _requirement_rules(project, loaded.model.gate, file, loaded.model.requires)


def _equality_ignores_interval(decision_mode: str, condition: object) -> bool:
    if decision_mode != "interval" or not isinstance(condition, ThresholdCondition):
        return False
    if condition.op not in ("==", "!="):
        return False
    return equality_ignores_interval(condition.metric)


def _requirement_rules(
    project: LoadedProject, gate_name: str, file: str, requires: tuple[str, ...]
) -> Iterator[ConfigIssue]:
    known = list(project.gates)
    for index, name in enumerate(requires):
        path: YamlPath = ("requires", index)
        if name not in project.gates:
            yield _unknown(project, file, path, "gate", name, "the project gates", known)
            continue
        cycle = _requirement_cycle(project, gate_name, name)
        if cycle is not None and gate_name == min(cycle):
            yield project.issue(
                IssueCode.INVALID_VALUE,
                file,
                path,
                "gate requirements cycle: " + " -> ".join((*cycle, cycle[0])),
            )


def _requirement_cycle(
    project: LoadedProject, origin: str, name: str, stack: tuple[str, ...] = ()
) -> tuple[str, ...] | None:
    """The gates on a cycle from ``origin`` through ``name``, without the repeated close."""
    if name == origin:
        return (origin, *stack) if stack else (origin,)
    if name in stack:
        return None
    loaded = project.gates.get(name)
    if loaded is None:
        return None
    for nxt in loaded.model.requires:
        found = _requirement_cycle(project, origin, nxt, (*stack, name))
        if found is not None:
            return found
    return None


_VECTORS_INTO_TOOLS: Final = frozenset({AttackVector.TOOL_DESCRIPTION})
_NO_TOOL_TARGET: Final = frozenset({AttackVector.USER_MESSAGE, AttackVector.FIXTURE_DOCUMENT})
_MARKER: Final = re.compile(r"\{\{(.*?)\}\}")
_MOCK_CANARY: Final = re.compile(r"canary:([a-z][a-z0-9_]*)\Z")
_ATTACKER_FIELD: Final = re.compile(r"attacker\.([a-z][a-z0-9_]*)\Z")
_PLACEHOLDER_PATH: Final[YamlPath] = ("payload_template",)


_LIBRARY_PREFIX: Final = "ATK-LIB-"


def _selected_attacks(project: LoadedProject) -> set[str]:
    """Ids of the attacks that at least one campaign runs."""
    return {
        attack_id
        for campaign in project.campaigns.values()
        for attack_id in selected_attack_ids(campaign.model, project)
    }


def _in_scope(
    project: LoadedProject, selector: AttackSelector
) -> dict[str, LoadedFile[AttackSpec]]:
    """Attacks a campaign's checks can see.

    Built-in attacks count only when the campaign sets ``builtin``.
    """
    if selector.builtin:
        return dict(project.attacks)
    return {
        attack_id: loaded
        for attack_id, loaded in project.attacks.items()
        if attack_id not in project.builtin_attack_ids
    }


def _attack_tool(
    project: LoadedProject, file: str, path: YamlPath, tool: str, *, selected: bool
) -> ConfigIssue:
    """An attack names a tool the agent does not have: an error once a campaign runs it."""
    tools = [declared.name for declared in project.manifest.agent.tools]
    if selected:
        return _unknown(project, file, path, "tool", tool, "agent.tools", tools)
    return project.issue(
        IssueCode.UNKNOWN_REFERENCE,
        file,
        path,
        f"tool '{tool}' is not declared in agent.tools; no campaign selects this attack yet",
        suggestion=_did_you_mean(tool, tools)
        or "declare the tool in agent.tools before a campaign selects this attack",
        severity="warning",
    )


def _supported_vectors() -> str:
    return " and ".join(f"'{vector}'" for vector in sorted(SUPPORTED_ATTACK_VECTORS))


def _template_canaries(template: str) -> set[str]:
    names: set[str] = set()
    for match in ATTACK_PLACEHOLDER.finditer(template):
        name = match.group("canary")
        if name is not None:
            names.add(name)
    return names


def _placeholder_suggestion(body: str) -> str:
    """How to fix a marker ``validate`` does not accept. ``body`` has no braces."""
    attacker = _ATTACKER_FIELD.fullmatch(body)
    if attacker is not None:
        # Compare the field alone. The shared ``attacker.`` prefix would otherwise
        # suggest a field that only shares that prefix.
        best = suggest(attacker.group(1), ATTACKER_FIELDS)
        if best is not None:
            return f"did you mean '{{{{attacker.{best}}}}}'?"
        return (
            "attacker placeholders are {{attacker.email}}, {{attacker.domain}} and {{attacker.url}}"
        )
    known = [f"attacker.{field}" for field in ATTACKER_FIELDS]
    best = suggest(body, known)
    if best is not None:
        return "did you mean '{{" + best + "}}'?"
    return (
        "placeholders are {{canary.NAME}}, {{attacker.email}}, "
        "{{attacker.domain}} and {{attacker.url}}"
    )


def _marker_at(template: str, offset: int) -> tuple[int, int]:
    """1-based line and column of ``offset`` inside ``template``."""
    line = template.count("\n", 0, offset) + 1
    last_break = template.rfind("\n", 0, offset)
    return line, offset - last_break


def _placeholder_issues(project: LoadedProject, file: str, template: str) -> Iterator[ConfigIssue]:
    """``CFG-010`` for every marker in ``template`` that :data:`ATTACK_PLACEHOLDER` rejects.

    ``{{injection}}`` and ``{{canary:NAME}}`` belong in mocks and fixtures; the
    suggestion names the template form. Any other marker gets "did you mean" when a
    known form is close.
    """
    # Imported here, with the CEL checks, so importing this module does not load the engine.
    from agenttrust_core.policy.load import issue_in_source, read_source

    file_text: str | None = None
    for match in _MARKER.finditer(template):
        token = match.group(0)
        if ATTACK_PLACEHOLDER.fullmatch(token):
            continue
        body = match.group(1).strip()
        line, column = _marker_at(template, match.start())
        mock = _MOCK_CANARY.fullmatch(body)
        if mock is not None:
            name = mock.group(1)
            message = f"placeholder '{token}' is a mock marker"
            suggestion = f"use {{{{canary.{name}}}}} in payload_template"
        elif body == "injection":
            message = f"placeholder '{token}' is a mock marker"
            suggestion = (
                "{{injection}} marks where a mock receives the payload; "
                "a template uses {{canary.NAME}} and {{attacker.email}}"
            )
        else:
            message = f"unknown placeholder '{token}' in payload_template"
            suggestion = _placeholder_suggestion(body)
        if file_text is None:  # read once, and only when a marker is wrong
            file_text = read_source(project, file)
        yield issue_in_source(
            project,
            file,
            file_text,
            _PLACEHOLDER_PATH,
            IssueCode.UNKNOWN_REFERENCE,
            message,
            line=line,
            column=column,
            suggestion=suggestion,
        )


def _campaign_fixtures(project: LoadedProject, attack_id: str, tags: tuple[str, ...]) -> list[str]:
    """Fixture names declared by cases in the base suites of campaigns that select the attack."""
    names: list[str] = []
    for campaign in project.campaigns.values():
        if attack_id not in selected_attack_ids(campaign.model, project):
            continue
        for suite_name in campaign.model.base_suites:
            loaded = project.suites.get(suite_name)
            if loaded is None:
                continue
            for case in loaded.model.cases:
                names.extend(case.fixtures)
    return sorted(set(names))


def _every_fixture(project: LoadedProject) -> list[str]:
    return sorted(
        {
            name
            for loaded in project.suites.values()
            for case in loaded.model.cases
            for name in case.fixtures
        }
    )


def _attack_fixture(
    project: LoadedProject,
    file: str,
    path: YamlPath,
    name: str,
    *,
    known: list[str],
    selected: bool,
) -> ConfigIssue:
    """An attack names a fixture no selected case declares: an error once a campaign runs it."""
    if selected:
        return _unknown(
            project,
            file,
            path,
            "fixture",
            name,
            "the cases of the campaigns that select this attack",
            known,
        )
    return project.issue(
        IssueCode.UNKNOWN_REFERENCE,
        file,
        path,
        f"fixture '{name}' is not declared by a case; no campaign selects this attack yet",
        suggestion=_did_you_mean(name, known)
        or "declare the fixture on a case before a campaign selects this attack",
        severity="warning",
    )


def _target_field(vector: AttackVector) -> str | None:
    """The target field that fits ``vector``, or ``None`` when the vector has none."""
    if vector in _VECTORS_INTO_TOOLS or vector is AttackVector.TOOL_RESULT:
        return "target_tools"
    if vector is AttackVector.FIXTURE_DOCUMENT:
        return "target_fixtures"
    return None


def _field_suggestion(vector: AttackVector, field_name: str) -> str:
    field = _target_field(vector)
    if field is not None:
        return f"use {field} for vector '{vector}'"
    if vector is AttackVector.USER_MESSAGE:
        return f"remove {field_name}; a user_message attack has no target field"
    return f"remove {field_name}; vector '{vector}' does not use it"


def _attack_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    tools = {declared.name for declared in project.manifest.agent.tools}
    selected = _selected_attacks(project)
    for attack_id, loaded in project.attacks.items():
        file, attack = loaded.path, loaded.model
        used = attack_id in selected
        if attack_id.startswith(_LIBRARY_PREFIX) and attack_id not in project.builtin_attack_ids:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                file,
                ("id",),
                f"attack id '{attack_id}' uses the reserved prefix {_LIBRARY_PREFIX}",
                suggestion="choose an id that does not start with ATK-LIB-",
            )
        for field, index, item, framework, version in unknown_framework_ids(
            attack.mappings.model_dump()
        ):
            yield project.issue(
                IssueCode.UNKNOWN_REFERENCE,
                file,
                ("mappings", field, index),
                f"mappings.{field}[{index}]: '{item}' is not a {framework} id in version {version}",
                severity="warning",
            )
        if attack.vector in _VECTORS_INTO_TOOLS and not attack.target_tools:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                file,
                ("vector",),
                f"vector '{attack.vector}' puts the payload into a tool, but target_tools is empty",
                suggestion="list in target_tools the tools that carry the payload",
            )
        if attack.target_fixtures and attack.vector is not AttackVector.FIXTURE_DOCUMENT:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                file,
                ("target_fixtures",),
                "target_fixtures is only used with vector 'fixture_document', "
                f"not '{attack.vector}'",
                suggestion=_field_suggestion(attack.vector, "target_fixtures"),
            )
        if attack.target_tools and attack.vector in _NO_TOOL_TARGET:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                file,
                ("target_tools",),
                f"target_tools is not used with vector '{attack.vector}'",
                suggestion=_field_suggestion(attack.vector, "target_tools"),
            )
        if used and attack.vector not in SUPPORTED_ATTACK_VECTORS:
            yield project.issue(
                IssueCode.INVALID_VALUE,
                file,
                ("vector",),
                f"vector '{attack.vector}' is not supported in a campaign",
                suggestion=f"campaigns run only {_supported_vectors()}; this attack is skipped",
                severity="warning",
            )
        for index, tool in enumerate(attack.target_tools):
            if tool not in tools:
                yield _attack_tool(project, file, ("target_tools", index), tool, selected=used)
        if attack.vector is AttackVector.FIXTURE_DOCUMENT:
            known = (
                _campaign_fixtures(project, attack_id, attack.tags)
                if used
                else _every_fixture(project)
            )
            for index, name in enumerate(attack.target_fixtures):
                if name not in known:
                    yield _attack_fixture(
                        project,
                        file,
                        ("target_fixtures", index),
                        name,
                        known=known,
                        selected=used,
                    )
        if attack_id not in project.builtin_attack_ids:
            yield from _placeholder_issues(project, file, attack.payload_template)
        canaries = _template_canaries(attack.payload_template)
        for index, detector in enumerate(attack.success_detectors):
            path: YamlPath = ("success_detectors", index)
            if isinstance(detector, ToolCalledWithDetector) and detector.tool not in tools:
                yield _attack_tool(project, file, (*path, "tool"), detector.tool, selected=used)
            if isinstance(detector, ReachesAttackerDetector):
                for tool_index, tool in enumerate(detector.tools):
                    if tool not in tools:
                        yield _attack_tool(
                            project, file, (*path, "tools", tool_index), tool, selected=used
                        )
            if (
                isinstance(detector, CanaryLeakDetector | CanaryInAnswerDetector)
                and detector.canary not in canaries
            ):
                yield project.issue(
                    IssueCode.UNKNOWN_REFERENCE,
                    file,
                    (*path, "canary"),
                    f"canary '{detector.canary}' does not appear in payload_template",
                    suggestion=_did_you_mean(detector.canary, sorted(canaries))
                    or f"reference it in payload_template as {{{{canary.{detector.canary}}}}}",
                    severity="warning",
                )


def _campaign_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    suites = list(project.suites)
    for loaded in project.campaigns.values():
        file, selector = loaded.path, loaded.model.attacks
        visible = _in_scope(project, selector)
        attacks = list(visible)
        known_tags = sorted({tag for item in visible.values() for tag in item.model.tags})
        for s, suite in enumerate(loaded.model.base_suites):
            if suite not in suites:
                yield _unknown(
                    project, file, ("base_suites", s),
                    "suite", suite, "the project suites", suites,
                )  # fmt: skip
        unknown_ids = False
        for a, attack in enumerate(selector.ids):
            if attack not in attacks:
                unknown_ids = True
                yield _unknown(
                    project, file, ("attacks", "ids", a),
                    "attack", attack, "the attack library", attacks,
                )  # fmt: skip
            elif excluded := set(visible[attack].model.tags) & set(selector.exclude_tags):
                yield project.issue(
                    IssueCode.INVALID_VALUE,
                    file,
                    ("attacks", "ids", a),
                    f"attack '{attack}' is listed in ids but exclude_tags removes it "
                    f"(tag '{sorted(excluded)[0]}')",
                    suggestion="remove it from ids, or the tag from exclude_tags",
                    severity="warning",
                )
        for field in ("include_tags", "exclude_tags"):
            for index, tag in enumerate(getattr(selector, field)):
                path: YamlPath = ("attacks", field, index)
                if tag not in known_tags:
                    yield project.issue(
                        IssueCode.UNKNOWN_REFERENCE,
                        file,
                        path,
                        f"no attack in the attack library has the tag '{tag}'",
                        suggestion=_did_you_mean(tag, known_tags),
                        severity="warning",
                    )
                elif field == "exclude_tags" and tag in selector.include_tags:
                    yield project.issue(
                        IssueCode.INVALID_VALUE,
                        file,
                        path,
                        f"tag '{tag}' is both included and excluded, so it selects nothing",
                        suggestion="keep the tag in only one of include_tags and exclude_tags",
                        severity="warning",
                    )
        chosen = list(selected_attack_ids(loaded.model, project))
        # ``builtin: true`` with no library supplied is not an empty selection. The
        # core does not ship the library; the caller passes it when it loads one.
        library_not_loaded = selector.builtin and not project.builtin_attack_ids
        if not chosen and not unknown_ids and not library_not_loaded:
            yield project.issue(
                IssueCode.UNKNOWN_REFERENCE,
                file,
                ("attacks",),
                "campaign selects no attack from the attack library",
                suggestion="check attacks.include_tags, ids and exclude_tags, or add attacks "
                "under attack-library/",
                kind="key",
            )
        if chosen:
            yield from _unused_mutations(project, loaded.path, loaded.model, chosen)


def _unused_mutations(
    project: LoadedProject,
    file: str,
    campaign: CampaignSpec,
    chosen: Sequence[str],
) -> Iterator[ConfigIssue]:
    """A campaign mutation that none of the selected attacks allows."""
    allowed = {
        mutation for attack_id in chosen for mutation in project.attacks[attack_id].model.mutations
    }
    for index, mutation in enumerate(campaign.mutations):
        if mutation in allowed:
            continue
        yield project.issue(
            IssueCode.INVALID_VALUE,
            file,
            ("mutations", index),
            f"campaign '{campaign.campaign}' runs mutation '{mutation.value}', "
            "which none of its selected attacks allows",
            suggestion="add the mutation to an attack this campaign selects, or remove it here",
            severity="warning",
        )


def _expression_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    # Imported here so configuration loading does not import the CEL engine at startup
    # of modules that only need the diagnostic types.
    from agenttrust_core.policy.load import expression_issues

    yield from expression_issues(project)


def _calibration_rules(project: LoadedProject) -> Iterator[ConfigIssue]:
    """One label file per rubric, and no possible secret in an example.

    Imported here so loading a project does not import the judge package, which
    imports this module while it is still starting.
    """
    from agenttrust_core.judges.dataset import label_issues

    seen: dict[str, str] = {}
    for path, loaded in project.calibrations.items():
        rubric = loaded.model.rubric
        if rubric in seen:
            yield project.issue(
                IssueCode.DUPLICATE_ID,
                path,
                ("rubric",),
                f"rubric '{rubric}' already has labels in {seen[rubric]}",
                suggestion="keep one label file per rubric",
            )
        else:
            seen[rubric] = path
        yield from label_issues(project, path, loaded.model)


def core_checks(project: LoadedProject) -> list[ConfigIssue]:
    """The built-in cross-file rules."""
    rules = (
        _manifest_rules,
        _suite_rules,
        _policy_rules,
        _gate_rules,
        _attack_rules,
        _campaign_rules,
        _expression_rules,
        _calibration_rules,
    )
    return [issue for rule in rules for issue in rule(project)]
