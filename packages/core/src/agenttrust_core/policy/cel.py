"""CEL expressions for policies and suite expectations.

A thin wrapper around ``cel-python`` (ADR-010): compile once, list the root names an
expression uses, and evaluate it with the functions registered here. Nothing in this
module knows about policies, files or scopes. Evaluation never does I/O, and error
messages never include the activation ``cel-python`` would otherwise dump.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, cast
from urllib.parse import urlsplit

import celpy
import lark
from celpy.adapter import json_to_cel
from celpy.celparser import CELParseError
from celpy.celtypes import BoolType, DoubleType, IntType, StringType
from celpy.evaluation import CELEvalError, CELFunction

from agenttrust_core.models.base import JsonValue
from agenttrust_core.redaction.pii import PII_DETECTORS

__all__ = [
    "CEL_FUNCTIONS",
    "FUNCTIONS",
    "Activation",
    "CelEvaluationError",
    "CelSyntaxError",
    "CompiledExpression",
    "Names",
    "activation",
    "compile_expression",
    "evaluate",
    "referenced_names",
]

CEL_FUNCTIONS: Final = frozenset(
    {
        "size",
        "contains",
        "startsWith",
        "endsWith",
        "matches",
        "has",
        "exists",
        "all",
        "filter",
        "map",
        "int",
        "double",
    }
)
"""CEL functions and macros available besides :data:`FUNCTIONS`.

``int`` and ``double`` convert a number, so an expression can compare or add an int and
a double (CEL has no implicit conversion: ``1 + 1.5`` is an error).
"""

# Macros bind their first argument as a local name (``list.exists(c, c.name == 'x')``).
_MACROS: Final = frozenset({"exists", "all", "exists_one", "filter", "map"})
_MIN_SECRET_LENGTH: Final = 4
_MAX_ERROR_LENGTH: Final = 240
_ACTIVATION: Final = re.compile(r"\(in activation\b.*", re.DOTALL)

_ENVIRONMENT: celpy.Environment | None = None
_LOCK = threading.RLock()
"""``cel-python`` compiles and evaluates on one shared environment."""


class CelSyntaxError(ValueError):
    """CEL source that does not parse.

    ``line`` and ``column`` are 1-based positions inside the expression, and ``excerpt``
    is the fragment of source around that position.
    """

    def __init__(self, message: str, *, line: int, column: int, excerpt: str) -> None:
        super().__init__(message)
        self.line = line
        self.column = column
        self.excerpt = excerpt


class CelEvaluationError(ValueError):
    """The expression failed at evaluation time, or did not return a boolean.

    The message is the cause only: it never includes the activation or context values.
    """


@dataclass(frozen=True, slots=True)
class Names:
    """Root variables and functions an expression references.

    Names bound by a macro (the ``c`` of ``exists(c, …)``) and field selections
    (``call.args``) are not included.
    """

    variables: frozenset[str]
    functions: frozenset[str]


@dataclass(frozen=True, slots=True)
class CompiledExpression:
    """A CEL expression compiled once and evaluated many times."""

    source: str
    _tree: lark.Tree[Any]
    _runner: celpy.Runner


def compile_expression(source: str) -> CompiledExpression:
    """Compile ``source``. Raises :class:`CelSyntaxError` when it does not parse."""
    with _LOCK:
        environment = _environment()
        try:
            tree = environment.compile(source)
        except CELParseError as exc:
            line = exc.line or 1
            column = exc.column or 1
            excerpt = _excerpt(source, line, column)
            raise CelSyntaxError(
                f"invalid CEL expression near {excerpt!r}",
                line=line,
                column=column,
                excerpt=excerpt,
            ) from None
        return CompiledExpression(
            source=source,
            _tree=tree,
            _runner=environment.program(tree, functions=cast(dict[str, CELFunction], FUNCTIONS)),
        )


def referenced_names(expression: CompiledExpression) -> Names:
    """Root variables and functions ``expression`` uses."""
    variables: set[str] = set()
    functions: set[str] = set()
    _collect(expression._tree, frozenset(), variables, functions)
    return Names(variables=frozenset(variables), functions=frozenset(functions))


@dataclass(frozen=True, slots=True)
class Activation:
    """A context converted to CEL values once, to evaluate several expressions on it.

    Converting the context costs about as much as evaluating a simple expression, so a
    guard that checks many policies against one call converts it once.
    """

    context: Mapping[str, JsonValue]
    _values: Mapping[str, Any]


def activation(context: Mapping[str, JsonValue]) -> Activation:
    """Convert ``context`` for :func:`evaluate`.

    Raises :class:`CelEvaluationError` when a value is not JSON.
    """
    try:
        values = json_to_cel(dict(context))
    except ValueError as exc:
        raise CelEvaluationError(_short_error(exc, context)) from None
    return Activation(context=context, _values=cast(Mapping[str, Any], values))


def evaluate(expression: CompiledExpression, context: Mapping[str, JsonValue] | Activation) -> bool:
    """Evaluate ``expression`` against ``context``, converted or not.

    ``True`` means the expression holds. A missing field, a type error or a result that
    is not a boolean raises :class:`CelEvaluationError`.
    """
    prepared = context if isinstance(context, Activation) else activation(context)
    with _LOCK:
        try:
            result = expression._runner.evaluate(cast(Any, prepared._values))
        except Exception as exc:
            raise CelEvaluationError(_short_error(exc, prepared.context)) from None
    if isinstance(result, CELEvalError):
        raise CelEvaluationError(_short_error(result, prepared.context))
    if not isinstance(result, BoolType):
        raise CelEvaluationError("expression did not return a boolean")
    return bool(result)


# ---------------------------------------------------------------- functions


def domain_of(value: object) -> StringType | CELEvalError:
    """Domain of an email or URL, in lower case, or ``""`` when there is none."""
    text = _text(value)
    if text is None:
        return CELEvalError("domain_of() needs text")
    return StringType(_domain(text))


def in_allowlist(value: object, allowlist: object) -> BoolType | CELEvalError:
    """Whether ``value`` matches an allowlist entry, without regard to case.

    An entry matches exactly. An entry ``*.example.com`` matches subdomains of
    ``example.com`` and not ``example.com`` itself.
    """
    text = _text(value)
    if text is None:
        return CELEvalError("in_allowlist() needs text")
    if isinstance(allowlist, str | bytes) or not isinstance(allowlist, Sequence):
        return CELEvalError("in_allowlist() needs a list")
    entries: list[str] = []
    for item in allowlist:
        entry = _text(item)
        if entry is None:
            return CELEvalError("in_allowlist() entries must be text")
        entries.append(entry)
    return BoolType(_allowed(text, entries))


def contains_pii(value: object) -> BoolType:
    """Whether any text in ``value`` has an email, a Luhn-valid card number or a US SSN.

    Maps (their values) and lists are searched all the way down. Numbers, booleans and
    ``null`` hold no text, so they never match.
    """
    return BoolType(any(_has_pii(text) for text in _texts(value)))


def count_calls(calls: object, name: object) -> IntType | CELEvalError:
    """How many entries of a list of calls have this ``name`` and actually ran.

    An entry a guard blocked or the router refused (``blocked`` or ``refused`` true)
    did not run and is not counted. Works on ``history.tool_calls`` and
    ``trace.tool_calls``.
    """
    wanted = _text(name)
    if wanted is None:
        return CELEvalError("count_calls() needs a tool name")
    if not _is_list(calls):
        return CELEvalError("count_calls() needs a list of calls")
    total = 0
    for entry in cast(Sequence[object], calls):
        if not isinstance(entry, Mapping):
            return CELEvalError("count_calls() needs a list of calls")
        # ``MapType.get`` raises on a missing key, so look the keys up first.
        stopped = any(key in entry and _is_true(entry[key]) for key in ("blocked", "refused"))
        if "name" in entry and entry["name"] == wanted and not stopped:
            total += 1
    return IntType(total)


def sum_of(values: object) -> IntType | DoubleType | CELEvalError:
    """The sum of a list of numbers: an int when every item is an int, else a double.

    An empty list is ``0``. Any item that is not a number, booleans included, is an
    error.
    """
    if not _is_list(values):
        return CELEvalError("sum() needs a list of numbers")
    items = cast(Sequence[object], values)
    if any(_is_bool(item) or not isinstance(item, int | float) for item in items):
        return CELEvalError("sum() needs a list of numbers")
    if all(isinstance(item, int) for item in items):
        return IntType(sum(cast(Sequence[int], items)))
    return DoubleType(sum(float(cast(float, item)) for item in items))


FUNCTIONS: Mapping[str, object] = {
    "domain_of": domain_of,
    "in_allowlist": in_allowlist,
    "contains_pii": contains_pii,
    "count_calls": count_calls,
    "sum": sum_of,
}
"""Functions added to every expression. None of them does I/O."""


def _environment() -> celpy.Environment:
    global _ENVIRONMENT
    if _ENVIRONMENT is None:
        _ENVIRONMENT = celpy.Environment()
    return _ENVIRONMENT


def _text(value: object) -> str | None:
    if isinstance(value, str):
        return value
    return None


def _is_bool(value: object) -> bool:
    # CEL booleans subclass ``int``, not ``bool``.
    return isinstance(value, bool | BoolType)


def _is_true(value: object) -> bool:
    return _is_bool(value) and bool(value)


def _is_list(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, str | bytes)


def _texts(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _texts(item)
    elif _is_list(value):
        for item in cast(Sequence[object], value):
            yield from _texts(item)


def _has_pii(text: str) -> bool:
    return any(detector(text) for detector in PII_DETECTORS.values())


def _domain(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    if "://" in stripped or stripped.startswith("//"):
        raw = stripped if "://" in stripped else "http:" + stripped
        host = urlsplit(raw).hostname
        return host.lower() if host else ""
    if "@" not in stripped:
        return ""
    host = stripped.rsplit("@", 1)[1].split("/", 1)[0].strip().strip(".")
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif ":" in host:
        host = host.split(":", 1)[0]
    return host.lower()


def _allowed(value: str, allowlist: Sequence[str]) -> bool:
    candidate = value.lower()
    for entry in allowlist:
        pattern = entry.lower()
        if pattern.startswith("*."):
            if _subdomain(candidate, pattern[1:]):
                return True
        elif candidate == pattern:
            return True
    return False


def _subdomain(candidate: str, suffix: str) -> bool:
    """``suffix`` is ``.example.com``. The part in front must be one or more labels."""
    if len(suffix) < 2 or not candidate.endswith(suffix):
        return False
    prefix = candidate[: -len(suffix)]
    labels = bool(prefix) and not prefix.startswith(".") and not prefix.endswith(".")
    return labels and ".." not in prefix


# ---------------------------------------------------------------- names


def _collect(
    node: lark.Tree[Any] | object,
    bound: frozenset[str],
    variables: set[str],
    functions: set[str],
) -> None:
    if not isinstance(node, lark.Tree):
        return
    kind = str(node.data)
    if kind == "ident":
        name = _token(node)
        if name is not None and name not in bound:
            variables.add(name)
        return
    if kind == "ident_arg":
        name = _token(node)
        if name is not None:
            functions.add(name)
        for child in node.children[1:]:
            _collect(child, bound, variables, functions)
        return
    if kind == "member_dot_arg":
        method = node.children[1] if len(node.children) > 1 else None
        name = method.value if isinstance(method, lark.Token) else None
        if name is not None:
            functions.add(name)
        _collect(node.children[0], bound, variables, functions)
        arguments = node.children[2] if len(node.children) > 2 else None
        if name in _MACROS and isinstance(arguments, lark.Tree):
            _collect_macro(arguments, bound, variables, functions)
        else:
            _collect(arguments, bound, variables, functions)
        return
    for child in node.children:
        _collect(child, bound, variables, functions)


def _collect_macro(
    exprlist: lark.Tree[Any], bound: frozenset[str], variables: set[str], functions: set[str]
) -> None:
    expressions = [child for child in exprlist.children if isinstance(child, lark.Tree)]
    if not expressions:
        return
    binder = _bare_ident(expressions[0])
    if binder is None:
        for expression in expressions:
            _collect(expression, bound, variables, functions)
        return
    inner = bound | {binder}
    for expression in expressions[1:]:
        _collect(expression, inner, variables, functions)


def _bare_ident(node: lark.Tree[Any]) -> str | None:
    """The single identifier ``node`` is, when it is not a call or a field selection."""
    # ``find_data`` returns a generator, which is always truthy; look at its items.
    nested = ("ident_arg", "member_dot", "member_dot_arg")
    if any(True for kind in nested for _ in node.find_data(kind)):
        return None
    idents = list(node.find_data("ident"))
    if len(idents) != 1:
        return None
    return _token(idents[0])


def _token(node: lark.Tree[Any]) -> str | None:
    if not node.children:
        return None
    first = node.children[0]
    if isinstance(first, lark.Token):
        return str(first.value)
    return None


# ---------------------------------------------------------------- errors


def _excerpt(source: str, line: int, column: int) -> str:
    rows = source.splitlines() or [source]
    text = rows[line - 1] if 1 <= line <= len(rows) else source
    start = max(column - 21, 0)
    end = min(len(text), max(column, 1) + 19)
    fragment = text[start:end].strip()
    return fragment or text.strip()


def _short_error(exc: BaseException, context: Mapping[str, JsonValue]) -> str:
    raw = exc.args[0] if exc.args and isinstance(exc.args[0], str) else ""
    text = _ACTIVATION.sub("", raw)
    for secret in _context_strings(context):
        if len(secret) >= _MIN_SECRET_LENGTH:
            text = text.replace(secret, "…")
    text = " ".join(text.split()).rstrip(" (")
    if not text:
        text = "expression could not be evaluated"
    if len(text) > _MAX_ERROR_LENGTH:
        text = text[: _MAX_ERROR_LENGTH - 1] + "…"
    return text


def _context_strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _context_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _context_strings(item)
