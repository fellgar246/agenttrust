"""Evaluator plugins named by a ``plugin`` expectation.

The suite names the entry point. This module loads that object when the
evaluator is created, so a plugin that fails to import stops the run before
the first trial. A failure inside ``evaluate`` leaves that expectation
unevaluated. ``SystemExit`` and ``KeyboardInterrupt`` still propagate.

A finding the plugin returns has to use a taxonomy code (``TOOL-003``) or a
plugin code (``X-<VENDOR>-001``) with its category. Any other code leaves the
expectation unevaluated, as an exception would.

The score records the entry point and the distribution that supplied it, as
``<distribution>@<version>``. The suite hash already covers the entry point
name and the ``with`` object. It does not cover the installed version: the
same suite file hashes the same way on every machine.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import PluginIncompatibleError, PluginLoadError
from agenttrust_core.evaluators.base import (
    EvaluatorKind,
    ExpectationEvaluator,
    FindingDraft,
    TrialView,
    Verdict,
    evaluator_id,
)
from agenttrust_core.models.config.suite import (
    Expectation,
    PluginExpectation,
    builtin_expectation_types,
)
from agenttrust_core.plugins import EVALUATORS_GROUP, LoadedPlugin, load

_TAXONOMY_CODE = re.compile(r"^(RSN|TOOL|SEC|OPS|PLAT)-\d{3}$")
_PLUGIN_CODE = re.compile(r"^X-[A-Z0-9]+-\d{3}$")

__all__ = ["PluginEvaluators", "load_plugin_evaluators"]


@dataclass(frozen=True, slots=True)
class BoundPlugin:
    """One loaded evaluator plugin, named the way its scores are stored."""

    name: str
    distribution: str
    version: str
    plugin_id: str
    kind: EvaluatorKind
    evaluate_with: Callable[[Expectation, TrialView], object]

    @property
    def id(self) -> str:
        return self.plugin_id

    @property
    def type(self) -> str:
        return "plugin"

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        try:
            result = self.evaluate_with(expectation, view)
        except Exception as error:
            return Verdict(
                passed=None,
                reason=(
                    f"plugin evaluator '{self.name}' from {self.distribution} failed: "
                    f"{type(error).__name__}: {error}"
                ),
            )
        if isinstance(result, Verdict):
            problem = _finding_problem(result.findings)
            if problem is None:
                return result
            return Verdict(
                passed=None,
                reason=f"plugin evaluator '{self.name}' from {self.distribution} {problem}",
            )
        return Verdict(
            passed=None,
            reason=(
                f"plugin evaluator '{self.name}' from {self.distribution} returned "
                f"{type(result).__name__}, not a verdict"
            ),
        )


def _finding_problem(findings: Sequence[FindingDraft]) -> str | None:
    """Why a plugin's findings cannot be stored, or ``None`` when they can."""
    for draft in findings:
        if _PLUGIN_CODE.match(draft.code):
            if draft.category is None:
                return f"returned plugin code '{draft.code}' without a category"
            continue
        if not _TAXONOMY_CODE.match(draft.code):
            return (
                f"returned finding code '{draft.code}', which is neither a taxonomy code "
                "nor a plugin code (X-<VENDOR>-001)"
            )
        prefix = draft.code.split("-", 1)[0]
        if draft.category is not None and draft.category.value != prefix:
            return f"returned '{draft.code}' with category {draft.category.value}"
    return None


class _Missing:
    """A plugin expectation whose entry point was not loaded with the evaluator."""

    def __init__(self, name: str) -> None:
        self.type = "plugin"
        self.id = evaluator_id("plugin")
        self.version = "0"
        self.kind = EvaluatorKind.DETERMINISTIC
        self._name = name

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        return Verdict(
            passed=None,
            reason=f"plugin evaluator '{self._name}' is not installed",
        )


class PluginEvaluators:
    """Dispatches every ``plugin`` expectation to the entry point it names."""

    type = "plugin"
    id = evaluator_id("plugin")
    version = "1"
    kind = EvaluatorKind.DETERMINISTIC

    def __init__(self, bindings: Mapping[str, BoundPlugin]) -> None:
        self._bindings = dict(bindings)

    def resolve(self, expectation: Expectation) -> ExpectationEvaluator:
        name = expectation.evaluator if isinstance(expectation, PluginExpectation) else ""
        return self._bindings.get(name) or _Missing(name or "plugin")

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        return self.resolve(expectation).evaluate(expectation, view)


def load_plugin_evaluators(project: LoadedProject) -> PluginEvaluators | None:
    """The plugins the suites name, or ``None`` when no suite uses one.

    Raises:
        PluginLoadError: a named plugin is missing, does not load, rejects its
            configuration, or has no ``evaluate`` method.
        PluginIncompatibleError: its API does not match, or it claims a built-in
            expectation type.
        DuplicatePluginError: two distributions publish the same entry point name.
    """
    payloads: dict[str, list[dict[str, object]]] = defaultdict(list)
    for suite in project.suites.values():
        for case in suite.model.cases:
            for expectation in case.expectations:
                if isinstance(expectation, PluginExpectation):
                    payloads[expectation.evaluator].append(dict(expectation.payload))
    if not payloads:
        return None
    builtin = builtin_expectation_types()
    bindings: dict[str, BoundPlugin] = {}
    for name, bodies in payloads.items():
        if name in builtin:
            raise PluginIncompatibleError(
                f"plugin evaluator '{name}' cannot replace the built-in evaluator of type '{name}'"
            )
        try:
            loaded = load(EVALUATORS_GROUP, name)
        except PluginLoadError as error:
            if "is not installed" in str(error):
                raise PluginLoadError(
                    f"evaluator plugin '{name}' is not installed (group {EVALUATORS_GROUP})"
                ) from error
            raise
        bindings[name] = _bind(loaded, bodies)
    return PluginEvaluators(bindings)


def _bind(loaded: LoadedPlugin, payloads: list[dict[str, object]]) -> BoundPlugin:
    plugin = _instance(loaded)
    declared = getattr(plugin, "type", None)
    if isinstance(declared, str) and declared in builtin_expectation_types():
        raise PluginIncompatibleError(
            f"plugin evaluator '{loaded.name}' from {loaded.distribution} declares "
            f"type '{declared}', which is a built-in expectation"
        )
    evaluate = getattr(plugin, "evaluate", None)
    if not callable(evaluate):
        raise PluginLoadError(
            f"evaluator plugin '{loaded.name}' from {loaded.distribution} has no evaluate method"
        )
    _validate(plugin, loaded, payloads)
    plugin_id = getattr(plugin, "id", None)
    if not isinstance(plugin_id, str) or not plugin_id:
        plugin_id = evaluator_id(loaded.name)
    kind = getattr(plugin, "kind", None)
    if not isinstance(kind, EvaluatorKind):
        kind = EvaluatorKind.DETERMINISTIC
    return BoundPlugin(
        name=loaded.name,
        distribution=loaded.distribution,
        version=f"{loaded.distribution}@{loaded.version}",
        plugin_id=plugin_id,
        kind=kind,
        evaluate_with=evaluate,
    )


def _instance(loaded: LoadedPlugin) -> object:
    obj = loaded.object
    if not isinstance(obj, type):
        return obj
    try:
        return obj()
    except Exception as error:
        raise PluginLoadError(
            f"evaluator plugin '{loaded.name}' from {loaded.distribution} "
            f"could not be constructed: {type(error).__name__}: {error}"
        ) from error


def _validate(plugin: object, loaded: LoadedPlugin, payloads: list[dict[str, object]]) -> None:
    check = getattr(plugin, "validate", None)
    if not callable(check):
        return
    for payload in payloads:
        try:
            check(payload)
        except Exception as error:
            raise PluginLoadError(
                f"evaluator plugin '{loaded.name}' from {loaded.distribution} "
                f"rejected its configuration: {type(error).__name__}: {error}"
            ) from error
