"""Safe YAML 1.2 reader that keeps the position of every key and value.

The tree is built directly from the parser's event stream, so no YAML constructor ever
runs: custom tags cannot create objects, and limits apply while reading. The reader
never raises for problems in the file content; it reports them as ``ConfigIssue``:

- ``CFG-001`` malformed YAML (including invalid UTF-8 and several documents in a file)
- ``CFG-002`` duplicate mapping key
- ``CFG-013`` file too large, nesting too deep, or too many aliases
- ``CFG-014`` forbidden YAML feature: custom tags, merge keys, complex keys, YAML 1.1

Plain scalars follow the YAML 1.2 core schema: ``no``, ``on`` and ``2024-01-01`` are
strings; ``017`` is the integer 17. Mapping keys are always strings.
"""

from __future__ import annotations

import codecs
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from pydantic import PositiveInt
from ruamel.yaml import YAML
from ruamel.yaml.error import MarkedYAMLError, YAMLError
from ruamel.yaml.events import (
    AliasEvent,
    DocumentStartEvent,
    MappingEndEvent,
    MappingStartEvent,
    ScalarEvent,
    SequenceEndEvent,
    SequenceStartEvent,
)
from ruamel.yaml.reader import ReaderError

from agenttrust_core.config.diagnostics import ConfigIssue, IssueCode
from agenttrust_core.config.positions import Position, PositionIndex, YamlPath, format_path
from agenttrust_core.models.base import ATModel

__all__ = [
    "ParseResult",
    "YamlLimits",
    "YamlValue",
    "parse_yaml",
    "read_limited",
    "read_yaml_file",
]

type YamlValue = bool | int | float | str | list[YamlValue] | dict[str, YamlValue] | None


class YamlLimits(ATModel):
    """Bounds that protect the reader from oversized or malicious files."""

    max_file_bytes: PositiveInt = 5_000_000
    max_depth: PositiveInt = 64
    """Maximum nesting of mappings and sequences, aliases included."""
    max_alias_expansions: PositiveInt = 1_000
    """Maximum number of alias references (``*name``) in a file."""
    max_nodes: PositiveInt = 1_000_000
    """Maximum number of values in the document once aliases are expanded."""


DEFAULT_LIMITS: Final = YamlLimits()


@dataclass(frozen=True, slots=True)
class ParseResult:
    """A parsed document, or the issues that prevented parsing it.

    ``tree`` is ``None`` when there are issues, and also for an empty file. Aliased
    subtrees are shared objects: treat the tree as read-only.
    """

    tree: YamlValue
    positions: PositionIndex
    issues: tuple[ConfigIssue, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.issues


# ---------------------------------------------------------------- YAML 1.2 core schema

_CORE: Final = "tag:yaml.org,2002:"
_STR: Final = _CORE + "str"
_NULL: Final = _CORE + "null"
_BOOL: Final = _CORE + "bool"
_INT: Final = _CORE + "int"
_FLOAT: Final = _CORE + "float"
_SEQ: Final = _CORE + "seq"
_MAP: Final = _CORE + "map"
_NON_SPECIFIC: Final = "!"

_NULL_RE: Final = re.compile(r"^(?:null|Null|NULL|~|)$")
_TRUE: Final = frozenset({"true", "True", "TRUE"})
_FALSE: Final = frozenset({"false", "False", "FALSE"})
_INT_RE: Final = re.compile(r"^[-+]?[0-9]+$")
_OCT_RE: Final = re.compile(r"^0o[0-7]+$")
_HEX_RE: Final = re.compile(r"^0x[0-9a-fA-F]+$")
_FLOAT_RE: Final = re.compile(r"^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$")
_INF_RE: Final = re.compile(r"^[-+]?\.(?:inf|Inf|INF)$")
_NAN_RE: Final = re.compile(r"^\.(?:nan|NaN|NAN)$")


_SURROGATE: Final = re.compile("[\ud800-\udfff]")


def _resolve_plain(text: str) -> YamlValue:
    """Value of an untagged plain scalar. Raises ``ValueError`` for oversized integers."""
    if _NULL_RE.match(text):
        return None
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    if _INT_RE.match(text):
        return int(text)
    if _OCT_RE.match(text):
        return int(text[2:], 8)
    if _HEX_RE.match(text):
        return int(text[2:], 16)
    if _FLOAT_RE.match(text):
        return float(text)
    if _INF_RE.match(text):
        return -math.inf if text.startswith("-") else math.inf
    if _NAN_RE.match(text):
        return math.nan
    return text


def _matches_tag(tag: str, value: YamlValue) -> bool:
    if tag == _NULL:
        return value is None
    if tag == _BOOL:
        return isinstance(value, bool)
    is_number = isinstance(value, int | float) and not isinstance(value, bool)
    if tag == _INT:
        return is_number and isinstance(value, int)
    return is_number  # _FLOAT


def _display_tag(tag: str) -> str:
    return "!!" + tag.removeprefix(_CORE) if tag.startswith(_CORE) else tag


# ---------------------------------------------------------------- tree builder


class _FatalIssueError(Exception):
    """Stops reading: the rest of the file cannot be interpreted safely."""

    def __init__(self, issue: ConfigIssue) -> None:
        super().__init__(issue.message)
        self.issue = issue


@dataclass(slots=True)
class _Anchor:
    value: YamlValue
    size: int
    height: int
    path: YamlPath


@dataclass(slots=True)
class _Frame:
    """An open mapping or sequence."""

    container: dict[str, YamlValue] | list[YamlValue]
    path: YamlPath
    at: Position
    key_at: Position
    anchor: str | None
    size: int = 1
    height: int = 1
    has_key: bool = False
    """Whether a mapping has read the key of its next value; if not, the next scalar is a key."""
    key: str = ""
    key_pos: Position = field(default_factory=lambda: Position(1, 1))
    seen: dict[str, Position] = field(default_factory=dict)


def _position(mark: Any) -> Position:
    return Position(mark.line + 1, mark.column + 1)


class _Builder:
    def __init__(self, file: str, limits: YamlLimits) -> None:
        self.file = file
        self.limits = limits
        self.positions = PositionIndex()
        self.issues: list[ConfigIssue] = []
        self.root: YamlValue = None
        self._stack: list[_Frame] = []
        self._anchors: dict[str, _Anchor] = {}
        self._aliases = 0
        self._nodes = 0
        self._documents = 0

    # -- issues

    def issue(
        self,
        code: IssueCode,
        message: str,
        at: Position | None,
        path: YamlPath = (),
        suggestion: str | None = None,
    ) -> ConfigIssue:
        return ConfigIssue(
            code=code,
            severity="error",
            file=self.file,
            line=at.line if at else None,
            column=at.column if at else None,
            path=format_path(path),
            message=message,
            suggestion=suggestion,
        )

    def report(
        self,
        code: IssueCode,
        message: str,
        at: Position | None,
        path: YamlPath = (),
        suggestion: str | None = None,
    ) -> None:
        self.issues.append(self.issue(code, message, at, path, suggestion))

    def abort(
        self,
        code: IssueCode,
        message: str,
        at: Position | None,
        path: YamlPath = (),
        suggestion: str | None = None,
    ) -> _FatalIssueError:
        return _FatalIssueError(self.issue(code, message, at, path, suggestion))

    def forbidden_tag(self, tag: str, at: Position, path: YamlPath) -> None:
        self.report(
            IssueCode.FORBIDDEN_YAML,
            f"YAML tag '{_display_tag(tag)}' is not allowed",
            at,
            path,
            "remove the tag; AgentTrust files only use plain values "
            "(strings, numbers, booleans, null, lists and mappings)",
        )

    # -- limits

    def count(self, nodes: int, at: Position) -> None:
        self._nodes += nodes
        if self._nodes > self.limits.max_nodes:
            raise self.abort(
                IssueCode.LIMIT_EXCEEDED,
                f"document expands to more than {self.limits.max_nodes:,} values (max_nodes)",
                at,
            )

    def check_depth(self, depth: int, at: Position) -> None:
        if depth > self.limits.max_depth:
            raise self.abort(
                IssueCode.LIMIT_EXCEEDED,
                f"nesting is deeper than the {self.limits.max_depth}-level limit (max_depth)",
                at,
            )

    # -- structure

    def expecting_key(self) -> bool:
        if not self._stack:
            return False
        top = self._stack[-1]
        return isinstance(top.container, dict) and not top.has_key

    def slot(self, at: Position) -> tuple[YamlPath, Position]:
        """Path and key position for the next value."""
        if not self._stack:
            return (), at
        top = self._stack[-1]
        if isinstance(top.container, list):
            return (*top.path, len(top.container)), at
        return (*top.path, top.key), top.key_pos

    def attach(
        self,
        value: YamlValue,
        *,
        size: int,
        height: int,
        path: YamlPath,
        key_at: Position,
        at: Position,
        anchor: str | None,
    ) -> None:
        self.positions.add(path, key=key_at, value=at)
        if anchor is not None:
            self._anchors[anchor] = _Anchor(value, size, height, path)
        if not self._stack:
            self.root = value
            return
        top = self._stack[-1]
        top.size += size
        top.height = max(top.height, height + 1)
        if isinstance(top.container, list):
            top.container.append(value)
            return
        key, key_pos = top.key, top.key_pos
        top.has_key = False
        first = top.seen.get(key)
        if first is not None:
            self.report(
                IssueCode.DUPLICATE_KEY,
                f"duplicate key '{key}'",
                key_pos,
                path,
                f"'{key}' is first defined on line {first.line}; keep only one definition",
            )
            return
        top.seen[key] = key_pos
        top.container[key] = value

    # -- events

    def feed(self, event: Any) -> None:
        if isinstance(event, ScalarEvent):
            self.on_scalar(event)
        elif isinstance(event, MappingStartEvent | SequenceStartEvent):
            self.on_start(event)
        elif isinstance(event, MappingEndEvent | SequenceEndEvent):
            self.on_end()
        elif isinstance(event, AliasEvent):
            self.on_alias(event)
        elif isinstance(event, DocumentStartEvent):
            self.on_document(event)

    def on_document(self, event: Any) -> None:
        at = _position(event.start_mark)
        self._documents += 1
        if self._documents > 1:
            raise self.abort(
                IssueCode.YAML_SYNTAX,
                "a file must contain a single YAML document",
                at,
                suggestion="remove the '---' separator or split the documents into files",
            )
        if event.version not in (None, (1, 2)):
            major, minor = event.version
            self.report(
                IssueCode.FORBIDDEN_YAML,
                f"YAML {major}.{minor} is not supported; files are read as YAML 1.2",
                at,
                suggestion="remove the '%YAML' directive",
            )

    def on_key(self, event: Any, at: Position) -> None:
        top = self._stack[-1]
        path = (*top.path, event.value)
        if event.tag not in (None, _NON_SPECIFIC, _STR):
            self.forbidden_tag(event.tag, at, path)
        if event.value == "<<" and event.style is None and event.tag is None:
            self.report(
                IssueCode.FORBIDDEN_YAML,
                "merge keys ('<<') are not supported in YAML 1.2",
                at,
                path,
                "repeat the fields, or use an alias ('*name') for the whole value",
            )
        if event.anchor is not None:
            self._anchors[event.anchor] = _Anchor(event.value, 1, 0, path)
        top.has_key, top.key, top.key_pos = True, event.value, at

    def on_scalar(self, event: Any) -> None:
        at = _position(event.start_mark)
        if _SURROGATE.search(event.value):
            event.value = self.unicode_text(event.value, at)
        if self.expecting_key():
            self.on_key(event, at)
            return
        path, key_at = self.slot(at)
        self.count(1, at)
        value = self.scalar_value(event, path, at)
        self.attach(value, size=1, height=0, path=path, key_at=key_at, at=at, anchor=event.anchor)

    def unicode_text(self, text: str, at: Position) -> str:
        """Join ``\\uD83D\\uDE00``-style surrogate pairs; report unpaired ones (``CFG-001``).

        YAML ``\\u`` escapes are 16-bit, so JSON-style pairs for characters beyond U+FFFF
        arrive as two surrogates. A lone surrogate cannot be stored as UTF-8 at all.
        """
        data = text.encode("utf-16-le", "surrogatepass")
        try:
            return data.decode("utf-16-le")
        except UnicodeDecodeError:
            self.report(
                IssueCode.YAML_SYNTAX,
                "string contains an unpaired surrogate escape (\\uD800-\\uDFFF)",
                at,
                self._stack[-1].path if self.expecting_key() else self.slot(at)[0],
                "write the character itself, or escape it as \\U0001F600",
            )
            return data.decode("utf-16-le", "replace")

    def scalar_value(self, event: Any, path: YamlPath, at: Position) -> YamlValue:
        tag: str | None = event.tag
        text: str = event.value
        if tag in (_NON_SPECIFIC, _STR) or (tag is None and event.style is not None):
            return text
        if tag is not None and tag not in (_NULL, _BOOL, _INT, _FLOAT):
            self.forbidden_tag(tag, at, path)
            return None
        try:
            value = _resolve_plain(text)
        except ValueError:
            self.report(
                IssueCode.LIMIT_EXCEEDED,
                "integer has too many digits",
                at,
                path,
                "write large numbers as strings",
            )
            return None
        if tag is None:
            return value
        if not _matches_tag(tag, value):
            self.report(
                IssueCode.YAML_SYNTAX,
                f"value is not a valid {_display_tag(tag)}",
                at,
                path,
                "remove the tag or fix the value",
            )
            return None
        if tag == _FLOAT and isinstance(value, int):
            return float(value)
        return value

    def on_start(self, event: Any) -> None:
        at = _position(event.start_mark)
        if self.expecting_key():
            raise self.abort(
                IssueCode.FORBIDDEN_YAML,
                "mapping keys must be plain values, not lists or mappings",
                at,
                self._stack[-1].path,
            )
        is_map = isinstance(event, MappingStartEvent)
        path, key_at = self.slot(at)
        if event.tag not in (None, _NON_SPECIFIC, _MAP if is_map else _SEQ):
            self.forbidden_tag(event.tag, at, path)
        self.check_depth(len(self._stack) + 1, at)
        self.count(1, at)
        container: dict[str, YamlValue] | list[YamlValue] = {} if is_map else []
        self._stack.append(_Frame(container, path, at, key_at, event.anchor))

    def on_end(self) -> None:
        frame = self._stack.pop()
        self.attach(
            frame.container,
            size=frame.size,
            height=frame.height,
            path=frame.path,
            key_at=frame.key_at,
            at=frame.at,
            anchor=frame.anchor,
        )

    def on_alias(self, event: Any) -> None:
        at = _position(event.start_mark)
        if self.expecting_key():
            raise self.abort(
                IssueCode.FORBIDDEN_YAML,
                "aliases cannot be used as mapping keys",
                at,
                self._stack[-1].path,
            )
        path, key_at = self.slot(at)
        anchor = self._anchors.get(event.anchor)
        if anchor is None:
            raise self.abort(
                IssueCode.YAML_SYNTAX,
                f"alias '*{event.anchor}' does not refer to an anchor defined before it",
                at,
                path,
                f"define '&{event.anchor}' on an earlier value (an anchor cannot refer to itself)",
            )
        self._aliases += 1
        if self._aliases > self.limits.max_alias_expansions:
            raise self.abort(
                IssueCode.LIMIT_EXCEEDED,
                f"more than {self.limits.max_alias_expansions:,} alias references "
                "(max_alias_expansions)",
                at,
                path,
            )
        self.check_depth(len(self._stack) + anchor.height, at)
        self.count(anchor.size, at)
        self.positions.add_alias(path, anchor.path)
        self.attach(
            anchor.value,
            size=anchor.size,
            height=anchor.height,
            path=path,
            key_at=key_at,
            at=at,
            anchor=None,
        )


# ---------------------------------------------------------------- entry points


def _syntax_issue(error: YAMLError, text: str, file: str) -> ConfigIssue:
    at: Position | None = None
    suggestion: str | None = None
    if isinstance(error, MarkedYAMLError):
        at = _position(error.problem_mark) if error.problem_mark is not None else None
        message = f"invalid YAML: {error.problem or error.context}"
        if error.context and error.problem and error.context_mark is not None:
            suggestion = f"{error.context} started on line {error.context_mark.line + 1}"
    elif isinstance(error, ReaderError):
        index = int(error.position)
        line_start = text.rfind("\n", 0, index) + 1
        at = Position(text.count("\n", 0, index) + 1, index - line_start + 1)
        message = f"invalid YAML: character U+{int(error.character):04X} is not allowed"
    else:  # pragma: no cover - every error the parser raises is one of the above
        message = "invalid YAML"
    return ConfigIssue(
        code=IssueCode.YAML_SYNTAX,
        severity="error",
        file=file,
        line=at.line if at else None,
        column=at.column if at else None,
        message=message,
        suggestion=suggestion,
    )


def _failed(issue: ConfigIssue) -> ParseResult:
    return ParseResult(None, PositionIndex(), (issue,))


def _decode_error(data: bytes, error: UnicodeDecodeError, file: str) -> ConfigIssue:
    before = data[: error.start]
    line_start = before.rfind(b"\n") + 1
    column = len(before[line_start:].decode("utf-8", errors="replace")) + 1
    return ConfigIssue(
        code=IssueCode.YAML_SYNTAX,
        severity="error",
        file=file,
        line=before.count(b"\n") + 1,
        column=column,
        message="file is not valid UTF-8",
        suggestion="save the file with UTF-8 encoding",
    )


def parse_yaml(data: bytes, file: str, limits: YamlLimits = DEFAULT_LIMITS) -> ParseResult:
    """Parse one YAML document. ``file`` is the path used in issues (relative to the root)."""
    if len(data) > limits.max_file_bytes:
        return _failed(
            ConfigIssue(
                code=IssueCode.LIMIT_EXCEEDED,
                severity="error",
                file=file,
                message=f"file is larger than the {limits.max_file_bytes:,}-byte limit "
                "(max_file_bytes)",
                suggestion="split the content into smaller files",
            )
        )
    data = data.removeprefix(codecs.BOM_UTF8)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        return _failed(_decode_error(data, error, file))

    builder = _Builder(file, limits)
    try:
        for event in YAML(typ="safe", pure=True).parse(text):
            builder.feed(event)
    except _FatalIssueError as abort:
        builder.issues.append(abort.issue)
    except YAMLError as error:
        builder.issues.append(_syntax_issue(error, text, file))
    issues = tuple(builder.issues)
    return ParseResult(None if issues else builder.root, builder.positions, issues)


def read_yaml_file(path: Path, file: str, limits: YamlLimits = DEFAULT_LIMITS) -> ParseResult:
    """Read and parse ``path``, never reading more than ``max_file_bytes`` + 1 bytes.

    Raises ``OSError`` if the file cannot be read: that is an environment problem, not
    a configuration issue.
    """
    return parse_yaml(read_limited(path, limits.max_file_bytes), file, limits)


def read_limited(path: Path, max_bytes: int) -> bytes:
    """Read at most ``max_bytes`` + 1 bytes: enough to tell that a file is too large."""
    with path.open("rb") as stream:
        return stream.read(max_bytes + 1)
