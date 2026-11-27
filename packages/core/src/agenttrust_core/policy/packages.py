"""Built-in policy packages.

Six policy sets, written in the language this version evaluates (``tool_call``, with
``call``, ``tool``, ``history`` and ``env``). Copy one into a project and list it
under ``policies``. ``agenttrust policy packages`` prints them.

``hours`` reads ``env.within_hours`` and, when the call carries one, ``call.args.hour``.
``roles`` reads ``env.role`` and ``env.allowed_roles``. This version has no caller
role and no clock in the context, so those two packages use the set's own constants.
"""

from __future__ import annotations

from pathlib import Path

from agenttrust_core.config.diagnostics import validate_tree
from agenttrust_core.config.yaml_io import read_yaml_file
from agenttrust_core.models.config.policy import PolicySetFile

__all__ = ["PACKAGES", "load_package", "package_names", "package_text"]

PACKAGES: tuple[str, ...] = ("pii", "spend", "high-risk", "domains", "hours", "roles")
"""Package name, which is also the ``policy_set`` of the file."""

_DIR = Path(__file__).with_name("builtin")


def package_names() -> tuple[str, ...]:
    """The built-in packages, in catalog order."""
    return PACKAGES


def package_text(name: str) -> str:
    """The YAML source of ``name``.

    Raises:
        ValueError: ``name`` is not a built-in package.
    """
    return _path(name).read_text(encoding="utf-8")


def load_package(name: str) -> PolicySetFile:
    """The validated policy set of ``name``.

    Raises:
        ValueError: ``name`` is unknown, or the package file does not validate.
    """
    path = _path(name)
    relative = f"policies/{name}.yaml"
    parsed = read_yaml_file(path, relative)
    model, issues = validate_tree(
        PolicySetFile, parsed.tree, file=relative, positions=parsed.positions
    )
    if model is None or issues or model.policy_set != name:
        raise ValueError(f"policy package '{name}' is not a valid policy set")
    return model


def _path(name: str) -> Path:
    if name not in PACKAGES:
        known = ", ".join(PACKAGES)
        raise ValueError(f"unknown policy package '{name}'; known packages: {known}")
    return _DIR / f"{name}.yaml"
