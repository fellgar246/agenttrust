"""Sandbox backends for AgentTrust: a fresh environment per trial for the agent runner.

``agenttrust run`` finds this package by name and calls ``create_backend``.
"""

from __future__ import annotations

from agenttrust_core.config.project import LoadedProject
from agenttrust_core.store.layout import store_root
from agenttrust_sandbox._version import __version__
from agenttrust_sandbox.backends import ProfileBackend

__all__ = ["ProfileBackend", "__version__", "create_backend"]


def create_backend(project: LoadedProject) -> ProfileBackend:
    """The backend for ``project``; nothing expensive happens until ``check``."""
    return ProfileBackend(
        project.root, project.manifest.sandbox.network, skip=(store_root(project.root),)
    )
