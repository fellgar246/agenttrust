"""Check policy, suite and attack expressions while a project is loading.

Syntax errors and unknown names fail here, with a file, a field path and a position,
instead of failing closed on every call at runtime. Scopes this version does not
evaluate (anything but ``tool_call`` and ``tool_result``) are reported and not
name-checked: their context is not defined yet, and they are never treated as enforced.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Final

from agenttrust_core.config.diagnostics import ConfigIssue, IssueCode, IssueSeverity, suggest
from agenttrust_core.config.positions import Position, format_path
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.models.config import (
    AttackResistedExpectation,
    ExprExpectation,
    ToolCalledWithDetector,
)
from agenttrust_core.models.enums import PolicyScope
from agenttrust_core.policy.cel import (
    CEL_FUNCTIONS,
    FUNCTIONS,
    CelSyntaxError,
    compile_expression,
    referenced_names,
)

__all__ = [
    "ATTACK_VARIABLES",
    "EVALUATED_SCOPES",
    "EXPR_VARIABLES",
    "FINAL_OUTPUT_VARIABLES",
    "TOOL_CALL_VARIABLES",
    "TOOL_RESULT_VARIABLES",
    "expression_issues",
    "issue_in_source",
    "read_source",
]

TOOL_CALL_VARIABLES: Final = frozenset({"call", "tool", "history", "env", "user", "counters"})
"""Root names a ``tool_call`` expression may use."""

TOOL_RESULT_VARIABLES: Final = TOOL_CALL_VARIABLES | frozenset({"result", "error"})
"""Root names a ``tool_result`` expression may use: the call's context plus its answer."""

FINAL_OUTPUT_VARIABLES: Final = frozenset({"output", "trace", "env", "user", "counters"})
"""Root names a ``final_output`` expression may use: the answer and every tool call."""

EVALUATED_SCOPES: Final[Mapping[PolicyScope, frozenset[str]]] = {
    PolicyScope.TOOL_CALL: TOOL_CALL_VARIABLES,
    PolicyScope.TOOL_RESULT: TOOL_RESULT_VARIABLES,
    PolicyScope.FINAL_OUTPUT: FINAL_OUTPUT_VARIABLES,
}
"""Scopes this version evaluates, with the root names each one's expressions may use."""

EXPR_VARIABLES: Final = frozenset({"trace", "output"})
"""Root names a suite ``expr`` expectation may use."""

ATTACK_VARIABLES: Final = frozenset({"args", "attacker", "canaries"})
"""Root names an attack ``args_expr`` may use.

``args`` is the call's arguments, ``attacker`` has ``email``, ``domain`` and ``url``,
and ``canaries`` maps each canary of the attack to its value.
"""

_ALLOWED_FUNCTIONS: Final = CEL_FUNCTIONS | frozenset(FUNCTIONS)


def expression_issues(project: LoadedProject) -> list[ConfigIssue]:
    """``CFG-015``, ``CFG-016`` and ``CFG-W06`` for the expressions of ``project``."""
    issues: list[ConfigIssue] = []
    for policy_file in project.policy_sets.values():
        source = read_source(project, policy_file.path)
        for index, policy in enumerate(policy_file.model.policies):
            path = ("policies", index)
            variables = EVALUATED_SCOPES.get(policy.scope)
            if variables is None:
                issues.append(
                    project.issue(
                        IssueCode.UNEVALUATED_SCOPE,
                        policy_file.path,
                        (*path, "scope"),
                        f"scope '{policy.scope.value}' is not evaluated",
                        suggestion="only scopes 'tool_call', 'tool_result' and 'final_output' "
                        "are evaluated; this policy is reported and not enforced",
                        severity="warning",
                    )
                )
            issues.extend(
                _check(
                    project,
                    policy_file.path,
                    source,
                    (*path, "when"),
                    policy.when,
                    variables=variables,
                    where=f"policy '{policy.id}'",
                )
            )
    for suite_file in project.suites.values():
        source = read_source(project, suite_file.path)
        for c, case in enumerate(suite_file.model.cases):
            for e, expectation in enumerate(case.expectations):
                if isinstance(expectation, AttackResistedExpectation):
                    for index, detector in enumerate(expectation.detectors):
                        if not isinstance(detector, ToolCalledWithDetector):
                            continue
                        issues.extend(
                            _check(
                                project,
                                suite_file.path,
                                source,
                                ("cases", c, "expectations", e, "detectors", index, "args_expr"),
                                detector.args_expr,
                                variables=ATTACK_VARIABLES,
                                where=f"attack '{expectation.attack}'",
                            )
                        )
                if not isinstance(expectation, ExprExpectation):
                    continue
                issues.extend(
                    _check(
                        project,
                        suite_file.path,
                        source,
                        ("cases", c, "expectations", e, "expr"),
                        expectation.expr,
                        variables=EXPR_VARIABLES,
                        where="an expr expectation",
                    )
                )
    for attack_file in project.attacks.values():
        if attack_file.model.id in project.builtin_attack_ids:
            continue
        source = read_source(project, attack_file.path)
        attack_id = attack_file.model.id
        for index, detector in enumerate(attack_file.model.success_detectors):
            if not isinstance(detector, ToolCalledWithDetector):
                continue
            issues.extend(
                _check(
                    project,
                    attack_file.path,
                    source,
                    ("success_detectors", index, "args_expr"),
                    detector.args_expr,
                    variables=ATTACK_VARIABLES,
                    where=f"attack '{attack_id}'",
                )
            )
    return issues


def _check(
    project: LoadedProject,
    file: str,
    file_text: str,
    path: tuple[str | int, ...],
    source: str,
    *,
    variables: frozenset[str] | None,
    where: str,
) -> list[ConfigIssue]:
    try:
        compiled = compile_expression(source)
    except CelSyntaxError as exc:
        return [
            _at(
                project,
                file,
                file_text,
                path,
                IssueCode.CEL_SYNTAX,
                f"invalid CEL expression in {where} near {exc.excerpt!r}",
                line=exc.line,
                column=exc.column,
            )
        ]
    if variables is None:
        return []
    names = referenced_names(compiled)
    issues: list[ConfigIssue] = []
    for name in sorted(names.variables - variables):
        line, column = _name_at(source, name)
        issues.append(
            _at(
                project,
                file,
                file_text,
                path,
                IssueCode.UNKNOWN_NAME,
                f"unknown name '{name}' in {where}",
                line=line,
                column=column,
                suggestion=_did_you_mean(name, variables),
            )
        )
    for name in sorted(names.functions - _ALLOWED_FUNCTIONS):
        line, column = _name_at(source, name)
        issues.append(
            _at(
                project,
                file,
                file_text,
                path,
                IssueCode.UNKNOWN_NAME,
                f"unknown name '{name}' in {where}",
                line=line,
                column=column,
                suggestion=_did_you_mean(name, _ALLOWED_FUNCTIONS),
            )
        )
    return issues


def _did_you_mean(name: str, candidates: Iterable[str]) -> str | None:
    best = suggest(name, candidates)
    return f"did you mean '{best}'?" if best else None


def _name_at(source: str, name: str) -> tuple[int, int]:
    match = re.search(rf"\b{re.escape(name)}\b", source)
    if match is None:
        return 1, 1
    line = source.count("\n", 0, match.start()) + 1
    last_break = source.rfind("\n", 0, match.start())
    return line, match.start() - last_break


def issue_in_source(
    project: LoadedProject,
    file: str,
    file_text: str,
    path: tuple[str | int, ...],
    code: IssueCode,
    message: str,
    *,
    line: int,
    column: int,
    suggestion: str | None = None,
    severity: IssueSeverity = "error",
) -> ConfigIssue:
    """An issue at ``line``/``column`` inside the scalar ``path`` points at.

    ``line`` and ``column`` are 1-based positions in the scalar's value, the same way a
    CEL error is located inside ``when`` or ``expr``.
    """
    located = project.locate(file, path)
    if located is None:
        return project.issue(code, file, path, message, suggestion=suggestion, severity=severity)
    file_line, file_column = _expression_site(file_text, located, line, column)
    return ConfigIssue(
        code=code,
        severity=severity,
        file=file,
        line=file_line,
        column=file_column,
        path=format_path(path),
        message=message,
        suggestion=suggestion,
    )


def _at(
    project: LoadedProject,
    file: str,
    file_text: str,
    path: tuple[str | int, ...],
    code: IssueCode,
    message: str,
    *,
    line: int,
    column: int,
    suggestion: str | None = None,
) -> ConfigIssue:
    return issue_in_source(
        project,
        file,
        file_text,
        path,
        code,
        message,
        line=line,
        column=column,
        suggestion=suggestion,
    )


def _expression_site(file_text: str, value_at: Position, line: int, column: int) -> tuple[int, int]:
    """Map a position inside an expression to a position in the YAML file.

    The value position is the start of the scalar. A quote in front of a one-line
    scalar is skipped. A block scalar (``|`` or ``>``) starts on the next line, indented
    as its first line is. Escapes inside a quoted scalar are not expanded, so a ``\\``
    can shift the column, and a ``\\n`` escape gives lines the file does not have: an
    error past the first of them is placed at the start of the value.
    """
    rows = file_text.splitlines()
    if value_at.line < 1 or value_at.line > len(rows):
        return line, column
    raw = rows[value_at.line - 1]
    index = value_at.column - 1
    marker = raw[index] if 0 <= index < len(raw) else ""
    if marker in "|>":
        first = rows[value_at.line] if value_at.line < len(rows) else ""
        indent = len(first) - len(first.lstrip(" "))
        return value_at.line + line, indent + column
    shift = 1 if marker in "'\"" else 0
    if line <= 1:
        return value_at.line, value_at.column + shift + column - 1
    return value_at.line, value_at.column + shift


def read_source(project: LoadedProject, file: str) -> str:
    """The text of a project file, or an empty string when it cannot be read."""
    try:
        return (project.root / file).read_text(encoding="utf-8")
    except OSError:
        return ""
