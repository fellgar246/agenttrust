"""The implementations of the harness ports that ``agenttrust run`` uses.

They live in packages the core does not depend on (the sandbox backends) or in core
modules that ship separately (the evaluator library, the policy engine), so they are
found by module name at run time. Each module exposes a factory that receives the
loaded project:

======================  ===============================  ============================
Component               Module                           Factory
======================  ===============================  ============================
sandbox backend         ``agenttrust_sandbox``           ``create_backend(project)``
evaluator               ``agenttrust_core.evaluators``   ``create_evaluator(project)``
policy checker          ``agenttrust_core.policy``       ``create_checker(project)``
======================  ===============================  ============================

A missing module or factory is an environment problem (exit code 2), never a reason to
fall back to the test doubles of ``agenttrust_core.testing``.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness import HarnessComponents

__all__ = ["COMPONENTS", "Component", "ComponentUnavailableError", "load_components"]


@dataclass(frozen=True, slots=True)
class Component:
    name: str
    module: str
    factory: str


COMPONENTS: Final = (
    Component("sandbox backend", "agenttrust_sandbox", "create_backend"),
    Component("evaluator", "agenttrust_core.evaluators", "create_evaluator"),
    Component("policy checker", "agenttrust_core.policy", "create_checker"),
)


class ComponentUnavailableError(Exception):
    """A component's module or factory cannot be found."""

    def __init__(self, component: Component) -> None:
        super().__init__(f"{component.name} not available: {component.module} is not installed")
        self.component = component


def _is_missing(error: ModuleNotFoundError, module: str) -> bool:
    """Whether ``error`` is about ``module`` itself (or a parent), not one of its imports."""
    return error.name is not None and (module == error.name or module.startswith(error.name + "."))


def _factory(component: Component) -> Callable[[LoadedProject], Any]:
    try:
        module = importlib.import_module(component.module)
    except ModuleNotFoundError as error:
        if _is_missing(error, component.module):
            raise ComponentUnavailableError(component) from None
        raise
    factory = getattr(module, component.factory, None)
    if not callable(factory):
        raise ComponentUnavailableError(component)
    return factory  # type: ignore[no-any-return]


def load_components(project: LoadedProject) -> HarnessComponents:
    """Create the sandbox backend, evaluator and policy checker for ``project``.

    Raises:
        ComponentUnavailableError: the first component (in table order) that is missing.
    """
    sandbox, evaluator, policies = (_factory(component)(project) for component in COMPONENTS)
    return HarnessComponents(sandbox=sandbox, evaluator=evaluator, policies=policies)
