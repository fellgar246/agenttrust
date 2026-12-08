"""Built-in policy packages.

Six policy sets to copy into a project and list under ``policies``.
``agenttrust policy packages`` prints them.

- ``pii`` blocks personal data in a call's free-text arguments (``contains_pii``) and
  redacts it in tool results (``tool_result``, ``redact``).
- ``spend`` blocks an amount above a hard cap or above a total for the conversation
  (``sum`` over ``history``), and asks for approval above a limit.
- ``high-risk`` asks for approval before a high-risk tool; a test case answers with
  ``approvals``.
- ``domains`` keeps recipients and URLs on an allowlist.
- ``hours`` reads ``env.within_hours`` and, when the call carries one, ``call.args.hour``:
  the context has no clock, on purpose, so a run stays reproducible.
- ``roles`` reads ``user.role`` and ``env.allowed_roles``.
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
