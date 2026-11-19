"""Map field paths in a parsed YAML document to lines and columns."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Final, Literal

__all__ = ["Position", "PositionIndex", "YamlPath", "format_path"]

type YamlPath = tuple[str | int, ...]
"""Path from the document root: mapping keys are ``str``, sequence indexes are ``int``."""

_IDENTIFIER: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")


@dataclass(frozen=True, slots=True)
class Position:
    """1-based location in a file."""

    line: int
    column: int


class PositionIndex:
    """Where each key and value of a document starts.

    ``locate`` answers for any path in the parsed tree, including paths that run through
    an alias: those resolve to the anchored node, where the content is actually written.
    """

    __slots__ = ("_aliases", "_keys", "_values")

    def __init__(self) -> None:
        self._keys: dict[YamlPath, Position] = {}
        self._values: dict[YamlPath, Position] = {}
        self._aliases: dict[YamlPath, YamlPath] = {}

    def add(self, path: YamlPath, *, key: Position, value: Position) -> None:
        """Record a node. For sequence items and the root, ``key`` is the value position."""
        self._keys[path] = key
        self._values[path] = value

    def add_alias(self, path: YamlPath, target: YamlPath) -> None:
        """Record that the node at ``path`` is an alias of the anchored node at ``target``."""
        self._aliases[path] = target

    def locate(self, path: YamlPath, kind: Literal["key", "value"] = "value") -> Position | None:
        """Position of the key or the value at ``path``; ``None`` if the path does not exist."""
        positions = self._keys if kind == "key" else self._values
        found = positions.get(path)
        if found is not None:
            return found
        # Inside an aliased subtree: continue from the anchored node.
        for size in range(len(path) - 1, 0, -1):
            target = self._aliases.get(path[:size])
            if target is not None:
                return self.locate(target + path[size:], kind)
        return None

    def nearest(
        self, path: YamlPath, kind: Literal["key", "value"] = "value"
    ) -> tuple[YamlPath, Position] | None:
        """The deepest existing ancestor of ``path`` (or ``path`` itself) and its position."""
        for size in range(len(path), -1, -1):
            prefix = path[:size]
            found = self.locate(prefix, kind)
            if found is not None:
                return prefix, found
        return None

    def __contains__(self, path: object) -> bool:
        return isinstance(path, tuple) and self.locate(path) is not None

    def __len__(self) -> int:
        return len(self._values)


def format_path(path: YamlPath) -> str:
    """Render a path for messages: ``cases[0].expectations[1].tool``.

    Keys that are not plain identifiers are quoted: ``mappings["owasp.llm"]``.
    """
    parts: list[str] = []
    for segment in path:
        if isinstance(segment, int):
            parts.append(f"[{segment}]")
        elif _IDENTIFIER.match(segment):
            parts.append(f".{segment}" if parts else segment)
        else:
            parts.append(f"[{json.dumps(segment, ensure_ascii=False)}]")
    return "".join(parts)
