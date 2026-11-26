"""Finding the harness components by module name."""

from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path

import pytest

from agenttrust_cli.components import (
    COMPONENTS,
    Component,
    ComponentUnavailableError,
    _factory,
    load_components,
)
from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.ports import TrialEvaluator
from agenttrust_core.testing.fakes import FakeEvaluator, FakeSandboxBackend, NoPolicies

REPO = Path(__file__).resolve().parents[3]


@pytest.fixture
def project() -> LoadedProject:
    options = LoadOptions(environ={}, dotenv=False)
    return load_project_or_raise(REPO / "examples" / "quickstart", options)


def _install(monkeypatch: pytest.MonkeyPatch, name: str, **attributes: object) -> None:
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    monkeypatch.setitem(sys.modules, name, module)


def test_every_component_comes_from_its_factory(
    project: LoadedProject, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend, evaluator, policies = FakeSandboxBackend(), FakeEvaluator(), NoPolicies()
    received: list[LoadedProject] = []

    def factory(value: object) -> object:
        def create(loaded: LoadedProject) -> object:
            received.append(loaded)
            return value

        return create

    _install(monkeypatch, "agenttrust_sandbox", create_backend=factory(backend))
    _install(monkeypatch, "agenttrust_core.evaluators", create_evaluator=factory(evaluator))
    _install(monkeypatch, "agenttrust_core.policy", create_checker=factory(policies))
    components = load_components(project)
    assert (components.sandbox, components.evaluator, components.policies) == (
        backend,
        evaluator,
        policies,
    )
    assert components.hooks == ()
    assert received == [project] * 3


def test_the_first_missing_component_is_reported(
    project: LoadedProject, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, "agenttrust_sandbox", create_backend=lambda loaded: FakeSandboxBackend())
    _install(monkeypatch, "agenttrust_core.evaluators")  # without its factory
    with pytest.raises(ComponentUnavailableError) as raised:
        load_components(project)
    assert raised.value.component == COMPONENTS[1]
    assert str(raised.value) == (
        "evaluator not available: agenttrust_core.evaluators is not installed"
    )


def test_a_module_without_its_factory_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, "agenttrust_sandbox", create_backend="not callable")
    with pytest.raises(ComponentUnavailableError):
        _factory(COMPONENTS[0])


def test_a_missing_parent_package_is_missing() -> None:
    component = Component("thing", "agenttrust_missing_package.module", "create")
    with pytest.raises(ComponentUnavailableError):
        _factory(component)


def test_a_broken_import_inside_the_module_is_not_hidden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "agenttrust_broken_component.py").write_text(
        "import agenttrust_dependency_that_does_not_exist\n", encoding="utf-8"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    importlib.invalidate_caches()
    component = Component("thing", "agenttrust_broken_component", "create")
    with pytest.raises(ModuleNotFoundError, match="agenttrust_dependency_that_does_not_exist"):
        _factory(component)
    monkeypatch.delitem(sys.modules, "agenttrust_broken_component", raising=False)


def test_the_real_evaluator_is_a_component(project: LoadedProject) -> None:
    evaluator = _factory(COMPONENTS[1])(project)
    assert isinstance(evaluator, TrialEvaluator)
