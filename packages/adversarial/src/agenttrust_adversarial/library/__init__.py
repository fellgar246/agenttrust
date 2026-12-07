"""Built-in attacks shipped with the package.

A file that fails to parse is a defect in the package: ``builtin_attacks`` raises
instead of returning configuration issues.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from importlib.resources import files

from pydantic import ValidationError

from agenttrust_core.config.hashing import looks_like_text
from agenttrust_core.config.project import LoadedFile
from agenttrust_core.config.yaml_io import parse_yaml
from agenttrust_core.models.config.attack import AttackSpec

__all__ = ["builtin_attacks", "builtin_source"]

_PREFIX = "builtin:"


class LibraryError(RuntimeError):
    """A built-in attack file is invalid."""


def builtin_attacks() -> Mapping[str, LoadedFile[AttackSpec]]:
    """Every built-in attack, keyed by id.

    ``path`` is ``builtin:<category>/<file>.yaml``. ``sha256`` is the file digest.
    """
    root = files("agenttrust_adversarial.library")
    categories = [path for path in root.iterdir() if path.is_dir()]
    resources: list[tuple[str, bytes]] = []
    for category in sorted(categories, key=lambda path: path.name):
        yaml_files = [path for path in category.iterdir() if path.name.endswith(".yaml")]
        for resource in sorted(yaml_files, key=lambda path: path.name):
            resources.append((f"{category.name}/{resource.name}", resource.read_bytes()))
    return _load(resources)


def _load(resources: list[tuple[str, bytes]]) -> Mapping[str, LoadedFile[AttackSpec]]:
    loaded: dict[str, LoadedFile[AttackSpec]] = {}
    for relative, data in resources:
        parsed = parse_yaml(data, f"{_PREFIX}{relative}")
        if not parsed.ok or not isinstance(parsed.tree, dict):
            raise LibraryError(f"{relative} did not parse as an attack")
        try:
            spec = AttackSpec.model_validate(parsed.tree)
        except ValidationError as exc:
            raise LibraryError(f"{relative} is not a valid attack") from exc
        if spec.id in loaded:
            raise LibraryError(f"{spec.id} is defined more than once")
        loaded[spec.id] = LoadedFile(path=f"{_PREFIX}{relative}", sha256=_digest(data), model=spec)
    if not loaded:
        raise LibraryError("the built-in library is empty")
    return loaded


def builtin_source(attack_id: str) -> str | None:
    """The YAML of a built-in attack, as written, or ``None`` when the id is unknown."""
    loaded = builtin_attacks()
    item = loaded.get(attack_id)
    if item is None:
        return None
    relative = item.path.removeprefix(_PREFIX)
    category, _, name = relative.partition("/")
    return (
        files("agenttrust_adversarial.library").joinpath(category, name).read_text(encoding="utf-8")
    )


def _digest(data: bytes) -> str:
    if looks_like_text(data):
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return "sha256:" + hashlib.sha256(data).hexdigest()
