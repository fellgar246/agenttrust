"""Snapshot of the configuration a run used, stored with the run.

The snapshot keeps the files exactly as they are on disk: ``${VAR}`` references stay
unresolved, so no secret value is ever written to the store.
"""

from __future__ import annotations

import hashlib

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import ConfigError
from agenttrust_core.models.domain import ConfigSnapshot, SnapshotFile
from agenttrust_core.store.base import ResultStore

__all__ = ["SNAPSHOT_DIR", "config_snapshot", "write_config_snapshot"]

SNAPSHOT_DIR = "config"
"""Run subdirectory that holds the snapshot."""


def config_snapshot(project: LoadedProject) -> ConfigSnapshot:
    """The ``config_snapshot`` of a run manifest: every file read and every variable used."""
    return ConfigSnapshot(
        files=tuple(
            SnapshotFile(path=path, sha256=digest) for path, digest in sorted(project.files.items())
        ),
        variables=project.variables,
    )


def write_config_snapshot(
    store: ResultStore, run_id: str, project: LoadedProject
) -> ConfigSnapshot:
    """Copy the raw bytes of every configuration file into ``<run>/config/``.

    Raises:
        ConfigError: if a file changed since the project was loaded, so the snapshot
            would not match the configuration the run is using.
    """
    snapshot = config_snapshot(project)
    for file in snapshot.files:
        data = (project.root / file.path).read_bytes()
        if "sha256:" + hashlib.sha256(data).hexdigest() != file.sha256:
            raise ConfigError(
                f"{file.path} changed after the project was loaded; load it again before "
                "starting the run"
            )
        store.write_artifact(run_id, f"{SNAPSHOT_DIR}/{file.path}", data, "application/yaml")
    return snapshot
