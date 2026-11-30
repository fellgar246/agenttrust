"""Package version, shared without importing the public modules."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

__all__ = ["package_version"]


def package_version() -> str:
    """Installed version, or ``0.0.0`` when the tree is not installed."""
    try:
        return version("agenttrust-adversarial")
    except PackageNotFoundError:  # pragma: no cover - only from an uninstalled tree
        return "0.0.0"
