"""Configuration issues: compiler-style diagnostics for project files.

``validate_tree`` validates a parsed YAML tree against a file model and turns every
Pydantic error into a ``ConfigIssue`` that points at the right line and column:

- ``CFG-003`` unknown field, at the key, with the closest valid field as suggestion
- ``CFG-004`` missing field, at the mapping that should contain it
- ``CFG-005`` invalid value, at the value
- ``CFG-006`` missing or unsupported ``version``
- ``CFG-008`` absolute path, or a path that climbs out of the project root
- ``CFG-W01`` (warning) unrecognized model parameter in ``model.params``
- ``CFG-015`` CEL expression that does not parse
- ``CFG-016`` CEL variable or function that is not in the expression's context
- ``CFG-017`` secret variable used in a field that is not allowed to hold one
- ``CFG-018`` a ``plugin`` expectation names an evaluator that is not installed
- ``CFG-W06`` (warning) policy scope that this version does not evaluate
- ``CFG-W07`` (warning) ``==`` or ``!=`` on a rate, mean, or percentile, which ignores the interval
- ``CFG-W08`` (warning) the agent's model has no known price, so its cost is reported as 0
- ``CFG-W09`` (warning) ``compare: baseline`` on a per-case metric, which is not compared yet

Messages never include the input value: a field that came from a variable is shown by
its reference (``${OPENAI_API_KEY}``), never by its value.
"""

from __future__ import annotations

import difflib
import re
import types
from collections.abc import Iterable, Iterator, Mapping, Sequence
from enum import StrEnum
from typing import Annotated, Any, Final, Literal, Self, Union, get_args, get_origin

from pydantic import (
    BaseModel,
    Field,
    NonNegativeInt,
    StringConstraints,
    Tag,
    ValidationError,
    model_validator,
)
from pydantic.fields import FieldInfo

from agenttrust_core.config.positions import Position, PositionIndex, YamlPath, format_path
from agenttrust_core.models.base import PATH_OUTSIDE_ROOT, ATModel
from agenttrust_core.models.config import ModelParams

__all__ = [
    "SUGGESTION_CUTOFF",
    "ConfigIssue",
    "IssueCode",
    "IssueSeverity",
    "ValidateReport",
    "ValidateSummary",
    "fields_at",
    "issues_from_validation_error",
    "sort_issues",
    "suggest",
    "unknown_model_parameters",
    "validate_tree",
]

IssueSeverity = Literal["error", "warning", "info"]

SUGGESTION_CUTOFF: Final = 0.6
"""Minimum ``difflib`` similarity for a "did you mean" suggestion."""


class IssueCode(StrEnum):
    """Stable diagnostic codes for configuration problems."""

    YAML_SYNTAX = "CFG-001"
    DUPLICATE_KEY = "CFG-002"
    UNKNOWN_FIELD = "CFG-003"
    MISSING_FIELD = "CFG-004"
    INVALID_VALUE = "CFG-005"
    UNSUPPORTED_VERSION = "CFG-006"
    FILE_NOT_FOUND = "CFG-007"
    PATH_OUTSIDE_ROOT = "CFG-008"
    DUPLICATE_ID = "CFG-009"
    UNKNOWN_REFERENCE = "CFG-010"
    INTERPOLATION_SYNTAX = "CFG-011"
    UNDEFINED_VARIABLE = "CFG-012"
    LIMIT_EXCEEDED = "CFG-013"
    FORBIDDEN_YAML = "CFG-014"
    CEL_SYNTAX = "CFG-015"
    UNKNOWN_NAME = "CFG-016"
    SECRET_IN_PLAIN_FIELD = "CFG-017"  # noqa: S105 - a diagnostic code, not a secret
    EVALUATOR_NOT_INSTALLED = "CFG-018"
    UNKNOWN_MODEL_PARAMETER = "CFG-W01"
    PLUGIN_NOT_INSTALLED = "CFG-W02"
    UNKNOWN_ADAPTER = "CFG-W03"
    LITERAL_SECRET = "CFG-W04"  # noqa: S105 - a diagnostic code, not a secret
    INVALID_DOTENV_LINE = "CFG-W05"
    UNEVALUATED_SCOPE = "CFG-W06"
    INTERVAL_EQUALITY = "CFG-W07"
    UNKNOWN_MODEL_PRICE = "CFG-W08"
    PER_CASE_BASELINE = "CFG-W09"


class ConfigIssue(ATModel):
    """One problem in a project file, located like a compiler error."""

    code: Annotated[str, StringConstraints(pattern=r"^[A-Z]+-[A-Z0-9]+$")]
    """Stable code such as ``CFG-003``; see ``IssueCode`` for the core catalog."""
    severity: IssueSeverity
    file: str
    """Path of the file, relative to the project root."""
    line: Annotated[int, Field(ge=1)] | None = None
    """1-based line, when the problem has a location."""
    column: Annotated[int, Field(ge=1)] | None = None
    """1-based column, when the problem has a location."""
    path: str = ""
    """Field path such as ``cases[0].expectations[1].tool``; empty for the whole file."""
    message: str
    """What is wrong. Never contains secret values."""
    suggestion: str | None = None
    """How to fix it, for example the closest valid field name."""


class ValidateSummary(ATModel):
    errors: NonNegativeInt
    warnings: NonNegativeInt
    files: NonNegativeInt
    """Number of files that were checked."""


class ValidateReport(ATModel):
    """Result of validating a project: the JSON output of ``agenttrust validate``."""

    ok: bool
    """``true`` when there are no errors (warnings are allowed)."""
    summary: ValidateSummary
    issues: tuple[ConfigIssue, ...] = ()
    """Sorted by file, line, column and code."""

    @classmethod
    def from_issues(cls, issues: Iterable[ConfigIssue], *, files: int) -> Self:
        ordered = tuple(sort_issues(issues))
        errors = sum(issue.severity == "error" for issue in ordered)
        warnings = sum(issue.severity == "warning" for issue in ordered)
        summary = ValidateSummary(errors=errors, warnings=warnings, files=files)
        return cls(ok=errors == 0, summary=summary, issues=ordered)

    @model_validator(mode="after")
    def _summary_matches_issues(self) -> Self:
        errors = sum(issue.severity == "error" for issue in self.issues)
        warnings = sum(issue.severity == "warning" for issue in self.issues)
        if (self.summary.errors, self.summary.warnings) != (errors, warnings):
            raise ValueError("summary counts do not match the issues")
        if self.ok != (errors == 0):
            raise ValueError("'ok' must be true exactly when there are no errors")
        return self


# ---------------------------------------------------------------- suggestions


def suggest(name: str, candidates: Iterable[str]) -> str | None:
    """The candidate most similar to ``name``, if any is similar enough."""
    matches = difflib.get_close_matches(name, list(candidates), n=1, cutoff=SUGGESTION_CUTOFF)
    return matches[0] if matches else None


def _did_you_mean(name: str, candidates: Iterable[str]) -> str | None:
    best = suggest(name, candidates)
    return f"did you mean '{best}'?" if best else None


# ---------------------------------------------------------------- model introspection


_SEQUENCES: Final = (tuple, list, Sequence)


def _is_model(annotation: Any) -> bool:
    return isinstance(annotation, type) and issubclass(annotation, BaseModel)


def _variant_names(annotation: Any) -> frozenset[str]:
    """Names Pydantic uses in error locations for a union member."""
    if not _is_model(annotation):
        return frozenset()
    names = {annotation.__name__}
    for field in annotation.model_fields.values():
        if get_origin(field.annotation) is Literal:
            names.update(str(value) for value in get_args(field.annotation))
    return frozenset(names)


def _alternatives(annotation: Any) -> Iterator[tuple[Any, frozenset[str]]]:
    """Concrete types an annotation can take, each with the names that select it."""
    origin = get_origin(annotation)
    if origin is Annotated:
        inner, *metadata = get_args(annotation)
        tags = frozenset(item.tag for item in metadata if isinstance(item, Tag))
        for alternative, names in _alternatives(inner):
            yield alternative, names | tags
    elif origin is Union or origin is types.UnionType:
        for argument in get_args(annotation):
            yield from _alternatives(argument)
    elif annotation is not type(None):
        yield annotation, _variant_names(annotation)


def _field(model: type[BaseModel], key: str) -> FieldInfo | None:
    for name, field in model.model_fields.items():
        if key in (name, field.alias):
            return field
    return None


def _step(annotation: Any, segment: str | int) -> list[Any]:
    found: list[Any] = []
    for alternative, names in _alternatives(annotation):
        origin, arguments = get_origin(alternative), get_args(alternative)
        if _is_model(alternative) and isinstance(segment, str):
            field = _field(alternative, segment)
            if field is not None:
                found.append(field.annotation)
            elif segment in names:
                found.append(alternative)
        elif isinstance(segment, int) and origin in _SEQUENCES and arguments:
            found.append(arguments[0])  # file models only use homogeneous tuples
        elif isinstance(segment, str) and origin in (dict, Mapping) and len(arguments) == 2:
            found.append(arguments[1])
    return found


def _resolve(model: type[BaseModel], loc: Sequence[str | int]) -> list[Any]:
    current: list[Any] = [model]
    for segment in loc:
        following = [found for annotation in current for found in _step(annotation, segment)]
        if following:  # segments that name nothing (validator labels) are skipped
            current = following
    return current


def fields_at(model: type[BaseModel], loc: Sequence[str | int]) -> tuple[str, ...]:
    """Valid field names (aliases where set) of the mapping at a Pydantic error location."""
    names: set[str] = set()
    for annotation in _resolve(model, loc):
        for alternative, _ in _alternatives(annotation):
            if _is_model(alternative):
                names.update(
                    field.alias or name for name, field in alternative.model_fields.items()
                )
    return tuple(sorted(names))


# ---------------------------------------------------------------- Pydantic errors


_QUOTED: Final = re.compile(r"'([^']*)'")
_MAPPING_TYPES: Final = frozenset({"model_type", "model_attributes_type", "dict_type"})
_LIST_TYPES: Final = frozenset({"tuple_type", "list_type"})
_MIN_REDACTED_LENGTH: Final = 4
"""Shorter values (``1``, ``on``) are not redacted inside messages: they would garble them."""
_EMBEDDED_HINT: Final = re.compile(r"^(?P<message>.+?); (?P<hint>did you mean .+)$", re.DOTALL)


_ABSENT: Final = object()


def _child(node: Any, segment: str | int) -> Any:
    """``node[segment]`` for a YAML mapping or sequence; ``_ABSENT`` if there is none."""
    if not isinstance(node, dict | list):
        return _ABSENT
    container: Any = node  # a str segment on a list raises TypeError, handled below
    try:
        return container[segment]
    except (KeyError, IndexError, TypeError):
        return _ABSENT


def _tree_path(tree: Any, loc: Sequence[str | int]) -> YamlPath:
    """The part of a Pydantic location that exists in the YAML tree.

    Pydantic adds segments that are not in the file, such as the variant of a
    discriminated union (``tool_called``); they are dropped.
    """
    path: list[str | int] = []
    node = tree
    for segment in loc:
        child = _child(node, segment)
        if child is not _ABSENT:
            node = child
            path.append(segment)
    return tuple(path)


def _value_at(tree: Any, path: YamlPath) -> Any:
    node = tree
    for segment in path:
        node = _child(node, segment)
    return None if node is _ABSENT else node


def _where(path: YamlPath) -> str:
    return f"in {format_path(path)}" if path else "at top level"


def _clean(message: str) -> str:
    for prefix in ("Value error, ", "Assertion failed, "):
        message = message.removeprefix(prefix)
    if len(message) > 1 and message[0].isupper() and message[1].islower():
        message = message[0].lower() + message[1:]
    return message


class _Mapper:
    def __init__(
        self,
        model: type[BaseModel],
        *,
        file: str,
        tree: Any,
        positions: PositionIndex,
        sources: Mapping[YamlPath, str],
    ) -> None:
        self.model = model
        self.file = file
        self.tree = tree
        self.positions = positions
        self.sources = sources
        # Values that came from variables are replaced by their reference in every
        # message, even ones written by a validator that echoes a related field.
        redactions = []
        for path, reference in sources.items():
            value = _value_at(tree, path)
            if isinstance(value, str) and len(value) >= _MIN_REDACTED_LENGTH:
                redactions.append((value, reference))
        self.redactions = sorted(redactions, key=lambda item: -len(item[0]))

    def redact(self, text: str) -> str:
        for value, reference in self.redactions:
            text = text.replace(value, reference)
        return text

    def issue(
        self,
        code: IssueCode,
        message: str,
        path: YamlPath,
        *,
        kind: Literal["key", "value"] = "value",
        suggestion: str | None = None,
        severity: IssueSeverity = "error",
    ) -> ConfigIssue:
        at: Position | None = self.positions.locate(path, kind)
        if at is None:
            nearest = self.positions.nearest(path, kind)
            at = nearest[1] if nearest else None
        return ConfigIssue(
            code=code,
            severity=severity,
            file=self.file,
            line=at.line if at else None,
            column=at.column if at else None,
            path=format_path(path),
            message=self.redact(message),
            suggestion=self.redact(suggestion) if suggestion else None,
        )

    def map(self, error: Mapping[str, Any]) -> ConfigIssue:
        kind: str = error["type"]
        loc: tuple[str | int, ...] = tuple(error["loc"])
        ctx: Mapping[str, Any] = error.get("ctx") or {}

        if kind == "extra_forbidden":
            path = _tree_path(self.tree, loc)
            key = str(loc[-1])
            return self.issue(
                IssueCode.UNKNOWN_FIELD,
                f"unknown field '{key}' {_where(path[:-1])}",
                path,
                kind="key",
                suggestion=_did_you_mean(key, fields_at(self.model, loc[:-1])),
            )
        if loc == ("version",):
            return self.version_issue(kind, ctx)
        if kind == "missing":
            path = _tree_path(self.tree, loc[:-1])
            name = str(loc[-1])
            return self.issue(
                IssueCode.MISSING_FIELD,
                f"missing required field '{name}' {_where(path)}",
                path,
                suggestion=f"add '{name}: …'",
            )
        path = _tree_path(self.tree, loc)
        if kind == "union_tag_not_found":
            name = str(ctx.get("discriminator", "")).strip("'")
            return self.issue(
                IssueCode.MISSING_FIELD,
                f"missing required field '{name}' {_where(path)}",
                path,
                suggestion=f"add '{name}: …'",
            )
        if kind == "union_tag_invalid":
            return self.union_tag_issue(path, ctx)
        if kind == PATH_OUTSIDE_ROOT:
            return self.issue(IssueCode.PATH_OUTSIDE_ROOT, _clean(str(error["msg"])), path)
        return self.value_issue(kind, path, error, ctx)

    def version_issue(self, kind: str, ctx: Mapping[str, Any]) -> ConfigIssue:
        expected = str(ctx.get("expected", "1"))
        if kind == "missing":
            return self.issue(
                IssueCode.UNSUPPORTED_VERSION,
                "missing 'version'",
                (),
                suggestion=f"add 'version: {expected}' at the top of the file",
            )
        return self.issue(
            IssueCode.UNSUPPORTED_VERSION,
            "unsupported file version",
            ("version",),
            suggestion=f"this version of AgentTrust reads 'version: {expected}'",
        )

    def union_tag_issue(self, path: YamlPath, ctx: Mapping[str, Any]) -> ConfigIssue:
        name = str(ctx.get("discriminator", "")).strip("'")
        expected = str(ctx.get("expected_tags", ""))
        tags = _QUOTED.findall(expected)
        target = (*path, name) if (*path, name) in self.positions else path
        return self.issue(
            IssueCode.INVALID_VALUE,
            f"unknown '{name}' {_where(path)}",
            target,
            suggestion=_did_you_mean(str(ctx.get("tag", "")), tags)
            or f"expected one of: {expected}",
        )

    def value_issue(
        self, kind: str, path: YamlPath, error: Mapping[str, Any], ctx: Mapping[str, Any]
    ) -> ConfigIssue:
        if kind in _MAPPING_TYPES:
            if not path and self.tree is None:
                message = "the file is empty"
            elif not path:
                message = "the file must contain a mapping of fields"
            else:
                message = "expected a mapping of fields"
        elif kind in _LIST_TYPES:
            message = "expected a list"
        else:
            message = _clean(str(error["msg"]))

        reference = self.sources.get(path)
        value = error.get("input")
        suggestion: str | None = None
        if reference is not None:
            message += f" (value from {reference})"
        elif (embedded := _EMBEDDED_HINT.match(message)) is not None:
            message, suggestion = embedded.group("message"), embedded.group("hint")
        elif kind in ("enum", "literal_error") and isinstance(value, str):
            suggestion = _did_you_mean(value, _QUOTED.findall(str(ctx.get("expected", ""))))
        return self.issue(IssueCode.INVALID_VALUE, message, path, suggestion=suggestion)


def issues_from_validation_error(
    error: ValidationError,
    *,
    model: type[BaseModel],
    file: str,
    tree: Any,
    positions: PositionIndex,
    sources: Mapping[YamlPath, str] | None = None,
) -> list[ConfigIssue]:
    """Translate a Pydantic error on ``model.model_validate(tree)`` into located issues.

    ``sources`` maps the paths of values that came from a variable to their reference
    (``${OPENAI_API_KEY}``), which is shown instead of the value.
    """
    mapper = _Mapper(model, file=file, tree=tree, positions=positions, sources=sources or {})
    issues: list[ConfigIssue] = []
    for item in error.errors(include_url=False):
        issue = mapper.map(item)
        if issue not in issues:
            issues.append(issue)
    return sort_issues(issues)


# ---------------------------------------------------------------- model parameters


def _extra_params(annotation: Any, node: Any, path: YamlPath) -> Iterator[YamlPath]:
    """Paths of keys under a ``ModelParams`` mapping that are not known parameters."""
    for alternative, _ in _alternatives(annotation):
        origin, arguments = get_origin(alternative), get_args(alternative)
        if alternative is ModelParams and isinstance(node, dict):
            yield from ((*path, key) for key in node if _field(ModelParams, key) is None)
        elif _is_model(alternative) and isinstance(node, dict):
            for key, child in node.items():
                field = _field(alternative, key)
                if field is not None:
                    yield from _extra_params(field.annotation, child, (*path, key))
        elif origin in _SEQUENCES and arguments and isinstance(node, list):
            for index, child in enumerate(node):
                yield from _extra_params(arguments[0], child, (*path, index))
        elif origin in (dict, Mapping) and len(arguments) == 2 and isinstance(node, dict):
            for key, child in node.items():
                yield from _extra_params(arguments[1], child, (*path, key))


def unknown_model_parameters(
    model: type[BaseModel], tree: Any, *, file: str, positions: PositionIndex
) -> list[ConfigIssue]:
    """Warnings for keys in ``model.params`` that AgentTrust does not recognize.

    They are passed to the provider unchanged, so they are not errors: providers have
    parameters of their own. A close match to a known parameter is suggested. The tree
    does not need to be valid otherwise.
    """
    known = tuple(ModelParams.model_fields)
    issues: list[ConfigIssue] = []
    for path in dict.fromkeys(_extra_params(model, tree, ())):
        key = str(path[-1])
        at = positions.locate(path, "key")
        issues.append(
            ConfigIssue(
                code=IssueCode.UNKNOWN_MODEL_PARAMETER,
                severity="warning",
                file=file,
                line=at.line if at else None,
                column=at.column if at else None,
                path=format_path(path),
                message=f"unrecognized model parameter '{key}' {_where(path[:-1])}",
                suggestion=_did_you_mean(key, known)
                or "it is passed to the provider unchanged; ignore this warning if the "
                "provider supports it",
            )
        )
    return issues


# ---------------------------------------------------------------- entry points


def sort_issues(issues: Iterable[ConfigIssue]) -> list[ConfigIssue]:
    """Order issues by file, line, column and code; issues without a position go first."""
    return sorted(issues, key=lambda i: (i.file, i.line or 0, i.column or 0, i.code))


def validate_tree[M: BaseModel](
    model: type[M],
    tree: Any,
    *,
    file: str,
    positions: PositionIndex,
    sources: Mapping[YamlPath, str] | None = None,
) -> tuple[M | None, list[ConfigIssue]]:
    """Validate a parsed YAML tree. Returns the model (``None`` on errors) and the issues."""
    issues = unknown_model_parameters(model, tree, file=file, positions=positions)
    try:
        instance = model.model_validate(tree)
    except ValidationError as error:
        issues += issues_from_validation_error(
            error, model=model, file=file, tree=tree, positions=positions, sources=sources
        )
        return None, sort_issues(issues)
    return instance, sort_issues(issues)
