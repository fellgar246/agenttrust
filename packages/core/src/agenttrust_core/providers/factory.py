"""The set of infrastructure providers a project runs with."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib.metadata import EntryPoint, entry_points
from pathlib import Path

from pydantic import JsonValue

from agenttrust_core.config.dotenv import DOTENV_FILE
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.config.semantic import PROVIDERS_ENTRY_POINT_GROUP
from agenttrust_core.errors import DuplicatePluginError, PluginLoadError
from agenttrust_core.logging import get_logger
from agenttrust_core.providers.base import JobQueue, ObjectStore, SecretStore, TraceSource
from agenttrust_core.providers.local import (
    EnvSecretStore,
    InMemoryJobQueue,
    LocalFSObjectStore,
)
from agenttrust_core.store.layout import TEMP_DIR, store_root

__all__ = ["ProviderPlugin", "Providers"]

_log = get_logger("providers")

type ProviderPlugin = Callable[[Providers, Mapping[str, JsonValue], Path], Providers]
"""What an ``agenttrust.providers`` entry point loads.

It is called as ``plugin(providers, config, project_root)``, where ``config`` is the
interpolated ``integrations.<name>`` block of ``agenttrust.yaml``, and returns the
providers with the ones it supplies replaced (``dataclasses.replace``).
"""


@dataclass(frozen=True, slots=True)
class Providers:
    """The provider instances in use; replace one with ``dataclasses.replace``."""

    object_store: ObjectStore
    job_queue: JobQueue
    secret_store: SecretStore
    trace_sources: tuple[TraceSource, ...] = ()

    @classmethod
    def local(
        cls,
        project_root: Path,
        *,
        environ: Mapping[str, str] | None = None,
        dotenv: bool = True,
    ) -> Providers:
        """Local providers: files under the store directory, in-memory queue, env secrets.

        ``environ`` (default: the process environment) sets ``AGENTTRUST_HOME`` and is
        where secrets are read from first; with ``dotenv``, ``<project_root>/.env`` next.
        """
        return cls(
            object_store=LocalFSObjectStore(store_root(project_root, environ), temp_dir=TEMP_DIR),
            job_queue=InMemoryJobQueue(),
            secret_store=EnvSecretStore(
                environ, dotenv_path=project_root / DOTENV_FILE if dotenv else None
            ),
        )

    @classmethod
    def from_manifest(
        cls, project: LoadedProject, *, environ: Mapping[str, str] | None = None
    ) -> Providers:
        """Local providers, then each ``integrations.<name>`` applied by its plugin.

        Integrations are applied in name order. One without an installed plugin keeps
        the local providers (``agenttrust validate`` reports it as ``CFG-W02``).

        Raises:
            DuplicatePluginError: two installed plugins claim the same integration.
            PluginLoadError: a plugin cannot be loaded or returns something else.
        """
        providers = cls.local(project.root, environ=environ)
        for name, config in sorted(project.manifest.integrations.items()):
            plugin = _load_plugin(name)
            if plugin is None:
                _log.warning(
                    "integration '%s' has no provider plugin installed; using local providers",
                    name,
                )
                continue
            configured = plugin(providers, config, project.root)
            if not isinstance(configured, Providers):
                raise PluginLoadError(
                    f"provider plugin '{name}' returned {type(configured).__name__}, not Providers"
                )
            providers = configured
        return providers


def _distribution(entry: EntryPoint) -> str:
    return entry.dist.name if entry.dist is not None else "an unknown distribution"


def _load_plugin(name: str) -> ProviderPlugin | None:
    found = list(entry_points(group=PROVIDERS_ENTRY_POINT_GROUP, name=name))
    if not found:
        return None
    if len(found) > 1:
        owners = " and ".join(sorted(_distribution(entry) for entry in found))
        raise DuplicatePluginError(f"integration '{name}' is provided by both {owners}")
    entry = found[0]
    try:
        plugin = entry.load()
    except Exception as error:
        raise PluginLoadError(
            f"provider plugin '{name}' from {_distribution(entry)} failed to load: "
            f"{type(error).__name__}: {error}"
        ) from error
    if not callable(plugin):
        raise PluginLoadError(f"provider plugin '{name}' ({entry.value}) is not callable")
    return plugin  # type: ignore[no-any-return]
