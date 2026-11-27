"""Export a policy set to Rego for an external OPA.

The process keeps evaluating CEL. This module translates the ``tool_call``
expressions it understands into a Rego module: comparisons, ``has``, ``matches``,
``domain_of``, ``in_allowlist``, ``in``, and ``&&``, ``||`` and ``!``. A macro, another
function, or a scope other than ``tool_call`` is listed as not translated and does not
become a ``deny`` rule. A translated rule decides with the same functions as CEL.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

import lark
from celpy.celtypes import BoolType
from celpy.evaluation import CELEvalError

from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config.policy import PolicySetFile, PolicySpec
from agenttrust_core.models.enums import PolicyScope
from agenttrust_core.policy.cel import (
    CelSyntaxError,
    compile_expression,
    domain_of,
    in_allowlist,
)

__all__ = ["RegoTranslation", "translate", "translated_violation"]

_OPS: Final = {
    "eq": "==",
    "ne": "!=",
    "lt": "<",
    "le": "<=",
    "gt": ">",
    "ge": ">=",
    "in": "in",
}
_HELPERS: Final = """
has_key(obj, name) if {
  name in object.keys(obj)
}

default domain_of(_) := ""

domain_of(value) := lower(split(split(value, "@")[1], "/")[0]) if {
  is_string(value)
  contains(value, "@")
  not contains(value, "://")
}

domain_of(value) := lower(split(split(split(value, "://")[1], "/")[0], ":")[0]) if {
  is_string(value)
  contains(value, "://")
}

in_allowlist(value, allow) if {
  is_string(value)
  some entry in allow
  lower(entry) == lower(value)
}

in_allowlist(value, allow) if {
  is_string(value)
  some entry in allow
  startswith(lower(entry), "*.")
  suffix := trim_prefix(lower(entry), "*")
  endswith(lower(value), suffix)
  prefix := trim_suffix(lower(value), suffix)
  prefix != ""
  not startswith(prefix, ".")
  not endswith(prefix, ".")
  not contains(prefix, "..")
}
"""


class _CannotTranslateError(Exception):
    """The expression uses something this export does not translate."""


class _FailedError(Exception):
    """A translated rule could not be decided. The message has no context values."""


@dataclass(frozen=True, slots=True)
class RegoTranslation:
    """Rego source for one policy set, and the policies left out of it."""

    policy_set: str
    source: str
    unsupported: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Expr:
    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        raise _CannotTranslateError

    def rego(self) -> str:
        raise _CannotTranslateError


@dataclass(frozen=True, slots=True)
class _Lit(_Expr):
    value: JsonValue

    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        return self.value

    def rego(self) -> str:
        if self.value is True:
            return "true"
        if self.value is False:
            return "false"
        if self.value is None:
            return "null"
        if isinstance(self.value, str):
            return _quote(self.value)
        if isinstance(self.value, int | float):
            return str(self.value)
        raise _CannotTranslateError


@dataclass(frozen=True, slots=True)
class _Path(_Expr):
    parts: tuple[str, ...]

    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        current: object = ctx
        for part in self.parts:
            if not isinstance(current, dict) or part not in current:
                raise _FailedError("missing field")
            current = current[part]
        if current is not None and not isinstance(current, str | int | float | bool | list | dict):
            raise _FailedError("missing field")
        return current

    def rego(self) -> str:
        return "input." + ".".join(self.parts)


@dataclass(frozen=True, slots=True)
class _Has(_Expr):
    path: _Path

    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        current: object = ctx
        for part in self.path.parts:
            if not isinstance(current, dict) or part not in current:
                return False
            current = current[part]
        return True

    def rego(self) -> str:
        parent = "input"
        for part in self.path.parts[:-1]:
            parent = f'object.get({parent}, "{part}", {{}})'
        return f'has_key({parent}, "{self.path.parts[-1]}")'


@dataclass(frozen=True, slots=True)
class _Not(_Expr):
    inner: _Expr

    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        return not _bool(self.inner.eval(ctx))

    def rego(self) -> str:
        return f"({self.inner.rego()}) == false"


@dataclass(frozen=True, slots=True)
class _And(_Expr):
    parts: tuple[_Expr, ...]

    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        return all(_bool(part.eval(ctx)) for part in self.parts)

    def rego(self) -> str:
        return " && ".join(f"({part.rego()})" for part in self.parts)


@dataclass(frozen=True, slots=True)
class _Or(_Expr):
    parts: tuple[_Expr, ...]

    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        return any(_bool(part.eval(ctx)) for part in self.parts)

    def rego(self) -> str:
        return " || ".join(f"({part.rego()})" for part in self.parts)


@dataclass(frozen=True, slots=True)
class _Compare(_Expr):
    op: str
    left: _Expr
    right: _Expr

    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        left = self.left.eval(ctx)
        right = self.right.eval(ctx)
        if self.op == "in":
            if not isinstance(right, list):
                raise _FailedError("in needs a list")
            return left in right
        if self.op in {"lt", "le", "gt", "ge"}:
            return _order(self.op, _number(left), _number(right))
        if self.op == "eq":
            return left == right
        if self.op == "ne":
            return left != right
        raise _CannotTranslateError

    def rego(self) -> str:
        return f"({self.left.rego()}) {_OPS[self.op]} ({self.right.rego()})"


@dataclass(frozen=True, slots=True)
class _Matches(_Expr):
    text: _Expr
    pattern: _Expr

    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        text = self.text.eval(ctx)
        pattern = self.pattern.eval(ctx)
        if not isinstance(text, str) or not isinstance(pattern, str):
            raise _FailedError("matches needs text")
        return re.search(pattern, text) is not None

    def rego(self) -> str:
        return f"regex.match({self.pattern.rego()}, {self.text.rego()})"


@dataclass(frozen=True, slots=True)
class _Call(_Expr):
    name: str
    args: tuple[_Expr, ...]

    def eval(self, ctx: Mapping[str, JsonValue]) -> JsonValue:
        values = tuple(arg.eval(ctx) for arg in self.args)
        if self.name == "domain_of":
            return _checked(domain_of(values[0]))
        if self.name == "in_allowlist":
            return _checked(in_allowlist(values[0], values[1]))
        raise _CannotTranslateError

    def rego(self) -> str:
        rendered = ", ".join(arg.rego() for arg in self.args)
        return f"{self.name}({rendered})"


def translate(model: PolicySetFile) -> RegoTranslation:
    """Rego that denies when a translated policy matches.

    Policies this export cannot translate are named in ``unsupported`` and omitted
    from ``deny``. Their ids still appear in a comment, so a reader can see what
    the module left out.
    """
    rules: list[str] = []
    unsupported: list[str] = []
    for policy in model.policies:
        parsed = _rule(policy)
        if parsed is None:
            unsupported.append(policy.id)
            continue
        message = policy.message or f"policy '{policy.id}' matched"
        rules.append(
            "deny contains {\n"
            f'  "policy": {_quote(policy.id)},\n'
            f'  "action": {_quote(policy.action.value)},\n'
            f'  "message": {_quote(message)}\n'
            "} if {\n"
            f"  {parsed.rego()}\n"
            "}"
        )
    ident = model.policy_set.replace("-", "_")
    lines = [
        f"# policy_set: {model.policy_set}",
        f"package agenttrust.{ident}",
        "",
        "import rego.v1",
        "",
        _HELPERS.strip(),
        "",
        "default deny := set()",
        "",
        *rules,
    ]
    for policy_id in unsupported:
        lines.append(f"# not translated: {policy_id}")
    source = "\n".join(lines).rstrip() + "\n"
    return RegoTranslation(model.policy_set, source, tuple(unsupported))


def translated_violation(
    model: PolicySetFile, policy_id: str, context: Mapping[str, JsonValue]
) -> bool:
    """Whether the translated rule for ``policy_id`` denies ``context``.

    Raises:
        ValueError: the policy is missing or its expression is not translated.
    """
    policy = next((item for item in model.policies if item.id == policy_id), None)
    if policy is None:
        raise ValueError(f"unknown policy '{policy_id}'")
    parsed = _rule(policy)
    if parsed is None:
        raise ValueError(f"policy '{policy_id}' is not translated")
    try:
        return _bool(parsed.eval(context))
    except _FailedError as exc:
        raise ValueError(f"policy '{policy_id}' could not be evaluated") from exc


def _rule(policy: PolicySpec) -> _Expr | None:
    if policy.scope is not PolicyScope.TOOL_CALL:
        return None
    try:
        tree = compile_expression(policy.when)._tree
        return _parse(tree)
    except (CelSyntaxError, _CannotTranslateError, _FailedError):
        return None


def _parse(node: lark.Tree[object]) -> _Expr:
    kind = str(node.data)
    if kind == "expr":
        return _parse(_one(node))
    if kind == "conditionalor":
        return _join(node, "conditionalor", _Or)
    if kind == "conditionaland":
        return _join(node, "conditionaland", _And)
    if kind == "relation":
        trees = _trees(node)
        if len(trees) == 2 and str(trees[0].data).startswith("relation_"):
            op = str(trees[0].data).removeprefix("relation_")
            if op not in _OPS:
                raise _CannotTranslateError
            return _Compare(op, _parse(_one(trees[0])), _parse(trees[1]))
        if len(trees) == 1:
            return _parse(trees[0])
        raise _CannotTranslateError
    if kind in {"addition", "multiplication"}:
        if _tokens(node):
            raise _CannotTranslateError
        return _parse(_one(node))
    if kind == "unary":
        if any(str(getattr(child, "data", "")) == "unary_not" for child in node.children):
            inner = next(child for child in _trees(node) if str(child.data) != "unary_not")
            return _Not(_parse(inner))
        return _parse(_one(node))
    if kind in {"member", "primary", "paren_expr"}:
        return _parse(_one(node))
    if kind == "member_dot":
        field = _tokens(node)[0]
        base = _parse(_one(node))
        if not isinstance(base, _Path):
            raise _CannotTranslateError
        return _Path((*base.parts, field))
    if kind == "member_dot_arg":
        method = _tokens(node)[0]
        receiver = _parse(_trees(node)[0])
        if method != "matches":
            raise _CannotTranslateError
        (argument,) = _args(node)
        return _Matches(receiver, argument)
    if kind == "ident":
        return _Path((_tokens(node)[0],))
    if kind == "literal":
        return _Lit(_literal(_tokens(node)[0]))
    if kind == "ident_arg":
        return _call(node)
    raise _CannotTranslateError


def _join(node: lark.Tree[object], kind: str, ctor: type[_And] | type[_Or]) -> _Expr:
    parts: list[_Expr] = []

    def walk(current: lark.Tree[object]) -> None:
        for child in _trees(current):
            if str(child.data) == kind:
                walk(child)
            else:
                parts.append(_parse(child))

    walk(node)
    if len(parts) == 1:
        return parts[0]
    return ctor(tuple(parts))


def _call(node: lark.Tree[object]) -> _Expr:
    name = _tokens(node)[0]
    args = _args(node)
    if name == "has" and len(args) == 1 and isinstance(args[0], _Path):
        return _Has(args[0])
    if name == "domain_of" and len(args) == 1:
        return _Call(name, args)
    if name == "in_allowlist" and len(args) == 2:
        return _Call(name, args)
    raise _CannotTranslateError


def _args(node: lark.Tree[object]) -> tuple[_Expr, ...]:
    lists = [child for child in _trees(node) if str(child.data) == "exprlist"]
    if not lists:
        return ()
    return tuple(_parse(child) for child in _trees(lists[0]))


def _trees(node: lark.Tree[object]) -> list[lark.Tree[object]]:
    return [child for child in node.children if isinstance(child, lark.Tree)]


def _one(node: lark.Tree[object]) -> lark.Tree[object]:
    trees = _trees(node)
    if len(trees) != 1:
        raise _CannotTranslateError
    return trees[0]


def _tokens(node: lark.Tree[object]) -> list[str]:
    return [str(child.value) for child in node.children if isinstance(child, lark.Token)]


def _literal(text: str) -> JsonValue:
    if text == "true":
        return True
    if text == "false":
        return False
    if text == "null":
        return None
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
        return _unescape(text[1:-1])
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    raise _CannotTranslateError


def _unescape(text: str) -> str:
    return (
        text.replace(r"\\", "\\")
        .replace(r"\"", '"')
        .replace(r"\'", "'")
        .replace(r"\n", "\n")
        .replace(r"\t", "\t")
    )


def _quote(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _bool(value: JsonValue) -> bool:
    if isinstance(value, bool):
        return value
    raise _FailedError("expression did not return a boolean")


def _number(value: JsonValue) -> int | float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise _FailedError("expression did not return a number")
    return value


def _order(op: str, left: int | float, right: int | float) -> bool:
    if op == "lt":
        return left < right
    if op == "le":
        return left <= right
    if op == "gt":
        return left > right
    return left >= right


def _checked(value: object) -> JsonValue:
    if isinstance(value, CELEvalError):
        raise _FailedError("function failed")
    if isinstance(value, BoolType):
        return bool(value)
    if isinstance(value, str):
        return str(value)
    raise _FailedError("function failed")
