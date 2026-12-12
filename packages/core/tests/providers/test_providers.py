"""``Providers``: local defaults and integrations applied by provider plugins."""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from project_files import MANIFEST
from pydantic import JsonValue

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import DuplicatePluginError, PluginLoadError
from agenttrust_core.providers import Providers
from agenttrust_core.providers.local import (
    EnvSecretStore,
    InMemoryJobQueue,
    JsonlTraceSource,
    LocalFSObjectStore,
)


def _project(tmp_path: Path, integrations: str = "") -> LoadedProject:
    (tmp_path / "agenttrust.yaml").write_text(MANIFEST + integrations, encoding="utf-8")
    return load_project_or_raise(tmp_path, LoadOptions(environ={"AT_BUCKET": "results"}))


INTEGRATIONS = """\
integrations:
  zeta:
    order: 2
  alpha:
    bucket: ${AT_BUCKET}
"""


class _Entry:
    def __init__(self, name: str, target: object, dist: str | None = "agenttrust-fake") -> None:
        self.name = name
        self.value = f"fake_plugin:{name}"
        self._target = target
        self.dist = None if dist is None else type("Dist", (), {"name": dist})()

    def load(self) -> object:
        if isinstance(self._target, Exception):
            raise self._target
        return self._target


@pytest.fixture
def installed(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[_Entry]]:
    plugins: dict[str, list[_Entry]] = {}

    def entry_points(*, group: str, name: str | None = None) -> list[_Entry]:
        if group != "agenttrust.providers":
            return []
        if name is None:
            return [entry for found in plugins.values() for entry in found]
        return plugins.get(name, [])

    monkeypatch.setattr("agenttrust_core.plugins.entry_points", entry_points)
    return plugins


def test_local_providers(tmp_path: Path) -> None:
    providers = Providers.local(tmp_path, environ={"API_KEY": "k"})
    assert isinstance(providers.object_store, LocalFSObjectStore)
    assert providers.object_store.root == (tmp_path / ".agenttrust").resolve()
    assert isinstance(providers.job_queue, InMemoryJobQueue)
    assert isinstance(providers.secret_store, EnvSecretStore)
    assert providers.secret_store.get("API_KEY").get_secret_value() == "k"
    assert providers.trace_sources == ()
    assert not (tmp_path / ".agenttrust").exists()  # nothing is created until used


def test_local_secrets_include_the_project_dotenv(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("API_KEY=from-dotenv\n", encoding="utf-8")
    assert Providers.local(tmp_path, environ={}).secret_store.has("API_KEY")
    assert not Providers.local(tmp_path, environ={}, dotenv=False).secret_store.has("API_KEY")


def test_local_providers_follow_agenttrust_home(tmp_path: Path) -> None:
    providers = Providers.local(tmp_path, environ={"AGENTTRUST_HOME": "ci-results"})
    assert isinstance(providers.object_store, LocalFSObjectStore)
    assert providers.object_store.root == (tmp_path / "ci-results").resolve()
    with pytest.raises(dataclasses.FrozenInstanceError):
        providers.job_queue = InMemoryJobQueue()  # type: ignore[misc]


def test_without_integrations_the_providers_are_local(
    tmp_path: Path, installed: dict[str, list[_Entry]]
) -> None:
    providers = Providers.from_manifest(_project(tmp_path), environ={})
    assert isinstance(providers.object_store, LocalFSObjectStore)


def test_integration_without_plugin_keeps_local_providers(
    tmp_path: Path, installed: dict[str, list[_Entry]], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="agenttrust.providers"):
        providers = Providers.from_manifest(_project(tmp_path, INTEGRATIONS), environ={})
    assert isinstance(providers.object_store, LocalFSObjectStore)
    assert "integration 'alpha' has no provider plugin installed" in caplog.text
    assert "integration 'zeta' has no provider plugin installed" in caplog.text


def test_plugins_apply_integrations_in_name_order(
    tmp_path: Path, installed: dict[str, list[_Entry]]
) -> None:
    calls: list[tuple[str, Mapping[str, JsonValue], Path]] = []

    def plugin(name: str) -> Any:
        def apply(providers: Providers, config: Mapping[str, JsonValue], root: Path) -> Providers:
            calls.append((name, config, root))
            source = JsonlTraceSource(name, "*.jsonl", root=root)
            return dataclasses.replace(providers, trace_sources=(*providers.trace_sources, source))

        return apply

    installed["alpha"] = [_Entry("alpha", plugin("alpha"))]
    installed["zeta"] = [_Entry("zeta", plugin("zeta"))]
    project = _project(tmp_path, INTEGRATIONS)
    providers = Providers.from_manifest(project, environ={})
    assert [source.id for source in providers.trace_sources] == ["alpha", "zeta"]
    assert calls == [
        ("alpha", {"bucket": "results"}, project.root),  # interpolated configuration
        ("zeta", {"order": 2}, project.root),
    ]


@pytest.mark.parametrize(
    ("entries", "error", "message"),
    [
        (
            [_Entry("alpha", ImportError("No module named 'boto3'"))],
            PluginLoadError,
            "provider plugin 'alpha' from agenttrust-fake failed to load: "
            "ImportError: No module named 'boto3'",
        ),
        ([_Entry("alpha", "not callable")], PluginLoadError, r"\(fake_plugin:alpha\) is not"),
        (
            [_Entry("alpha", lambda *args: "wrong")],
            PluginLoadError,
            "returned str, not Providers",
        ),
        (
            [_Entry("alpha", print, "agenttrust-b"), _Entry("alpha", print, None)],
            DuplicatePluginError,
            "provided by both agenttrust-b and an unknown distribution",
        ),
    ],
)
def test_broken_plugins(
    tmp_path: Path,
    installed: dict[str, list[_Entry]],
    entries: list[_Entry],
    error: type[Exception],
    message: str,
) -> None:
    installed["alpha"] = entries
    with pytest.raises(error, match=message):
        Providers.from_manifest(_project(tmp_path, INTEGRATIONS), environ={})
