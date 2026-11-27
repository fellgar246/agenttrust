"""Policies compiled once, and the load that checks a trial's copy of them.

``create_guards`` reads each policy file from the project copy the sandbox prepared,
compiles it and checks that its ``config_hash`` is the one the run planned. A missing
file, a file that does not validate, or a different version raises :class:`PolicyLoadError`
and the runner stops before the trial is ready.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from agenttrust_core.config.diagnostics import suggest, validate_tree
from agenttrust_core.config.hashing import HashKind, config_hash
from agenttrust_core.config.paths import check_project_path
from agenttrust_core.config.yaml_io import read_yaml_file
from agenttrust_core.errors import PolicyLoadError
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.config import PolicySetFile, PolicySpec
from agenttrust_core.models.enums import PolicyAction, PolicyScope
from agenttrust_core.models.execution import PolicySetRef
from agenttrust_core.policy.cel import (
    CEL_FUNCTIONS,
    FUNCTIONS,
    Activation,
    CelEvaluationError,
    CelSyntaxError,
    CompiledExpression,
    compile_expression,
    evaluate,
    referenced_names,
)
from agenttrust_core.policy.load import TOOL_CALL_VARIABLES

__all__ = [
    "CompiledPolicy",
    "CompiledPolicySet",
    "Outcome",
    "applies",
    "check_attributes",
    "compile_policy_set",
    "judge",
    "load_policy_set",
]

_STOPPING = frozenset({PolicyAction.BLOCK, PolicyAction.REQUIRE_APPROVAL})
_FUNCTIONS = CEL_FUNCTIONS | frozenset(FUNCTIONS)
_PATH_PROBLEM = {
    "outside": "is outside the project",
    "missing": "is missing",
    "not_a_file": "is not a file",
}


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    """One policy, compiled, with the set it belongs to."""

    spec: PolicySpec
    expression: CompiledExpression
    set_name: str
    version: str
    """``config_hash`` of the policy set."""
    env: Mapping[str, JsonValue]


@dataclass(frozen=True, slots=True)
class CompiledPolicySet:
    name: str
    version: str
    policies: tuple[CompiledPolicy, ...]


@dataclass(frozen=True, slots=True)
class Outcome:
    """What evaluating one policy produced.

    ``counts`` means the policy is violated (an evaluation error counts only when
    ``on_error`` is ``block``). ``stops`` means that violation stops the call:
    ``block`` and ``require_approval`` do, ``log`` and ``warn`` do not.
    """

    result: Literal["pass", "violation", "error"]
    counts: bool
    stops: bool
    reason: str | None
    error: str | None


def applies(policy: CompiledPolicy, tool_name: str) -> bool:
    """Whether ``policy`` is a ``tool_call`` policy that covers ``tool_name``.

    A policy with no ``match`` covers every tool. Any other scope is not evaluated.
    """
    if policy.spec.scope is not PolicyScope.TOOL_CALL:
        return False
    match = policy.spec.match
    return match is None or tool_name in match.tool


def judge(policy: CompiledPolicy, context: Mapping[str, JsonValue] | Activation) -> Outcome:
    """Evaluate ``policy`` on ``context``. An error never carries values from ``context``."""
    try:
        violated = evaluate(policy.expression, context)
    except CelEvaluationError as exc:
        message = str(exc)
        counts = policy.spec.on_error == "block"
        return Outcome(
            result="error",
            counts=counts,
            stops=counts and policy.spec.action in _STOPPING,
            reason=message,
            error=message,
        )
    if not violated:
        return Outcome(result="pass", counts=False, stops=False, reason=None, error=None)
    return Outcome(
        result="violation",
        counts=True,
        stops=policy.spec.action in _STOPPING,
        reason=policy.spec.message or f"policy '{policy.spec.id}' matched",
        error=None,
    )


def check_attributes(policy: CompiledPolicy, outcome: Outcome) -> dict[str, JsonValue]:
    """Attributes of the ``policy.check`` span for one evaluation."""
    attributes: dict[str, JsonValue] = {
        "agenttrust.policy.id": policy.spec.id,
        "agenttrust.policy.set": policy.set_name,
        "agenttrust.policy.version": policy.version,
        "agenttrust.policy.result": outcome.result,
        "agenttrust.policy.action": policy.spec.action.value,
    }
    if outcome.error is not None:
        attributes["agenttrust.policy.error"] = outcome.error
    return attributes


def compile_policy_set(model: PolicySetFile, version: str) -> CompiledPolicySet:
    """Compile every policy of ``model``. Raises :class:`PolicyLoadError` when one cannot."""
    env = dict(model.env)
    policies = tuple(_compile(model.policy_set, policy, version, env) for policy in model.policies)
    return CompiledPolicySet(name=model.policy_set, version=version, policies=policies)


def load_policy_set(ref: PolicySetRef, project_root: Path) -> CompiledPolicySet:
    """Load ``ref`` from ``project_root`` and require its planned ``config_hash``.

    Raises:
        PolicyLoadError: the path is missing, the file is missing or outside the project,
            it does not validate, or its hash is not ``ref.config_hash``.
    """
    if ref.path is None:
        raise PolicyLoadError(f"policy set '{ref.name}' has no path")
    checked = check_project_path(project_root, ref.path)
    if checked.path is None:
        problem = _PATH_PROBLEM[checked.problem or "missing"]
        raise PolicyLoadError(f"policy set '{ref.name}' at '{ref.path}' {problem}")
    model = _read(ref, checked.path)
    if model.policy_set != ref.name:
        raise PolicyLoadError(
            f"policy file '{ref.path}' declares set '{model.policy_set}', not '{ref.name}'"
        )
    version = config_hash(HashKind.POLICY_SET, model)
    compiled = compile_policy_set(model, version)
    if version != ref.config_hash:
        raise PolicyLoadError(
            f"policy set '{ref.name}' at '{ref.path}' does not match the version the run planned"
        )
    return compiled


def _read(ref: PolicySetRef, path: Path) -> PolicySetFile:
    relative = ref.path or ""
    try:
        parsed = read_yaml_file(path, relative)
    except OSError:
        raise PolicyLoadError(
            f"policy set '{ref.name}' at '{relative}' could not be read"
        ) from None
    if parsed.tree is None or parsed.issues:
        detail = _detail(parsed.issues)
        raise PolicyLoadError(f"policy set '{ref.name}' at '{relative}' is not valid: {detail}")
    model, issues = validate_tree(
        PolicySetFile, parsed.tree, file=relative, positions=parsed.positions
    )
    if model is None:
        raise PolicyLoadError(
            f"policy set '{ref.name}' at '{relative}' is not valid: {_detail(issues)}"
        )
    return model


def _detail(issues: Sequence[object]) -> str:
    message = getattr(issues[0], "message", None) if issues else None
    return message if isinstance(message, str) and message else "the file could not be read"


def _compile(
    set_name: str,
    spec: PolicySpec,
    version: str,
    env: Mapping[str, JsonValue],
) -> CompiledPolicy:
    try:
        expression = compile_expression(spec.when)
    except CelSyntaxError as exc:
        raise PolicyLoadError(
            f"policy set '{set_name}' is not valid: policy '{spec.id}' has invalid CEL near "
            f"{exc.excerpt!r}"
        ) from None
    _check_names(set_name, spec, expression)
    return CompiledPolicy(
        spec=spec, expression=expression, set_name=set_name, version=version, env=env
    )


def _check_names(set_name: str, spec: PolicySpec, expression: CompiledExpression) -> None:
    if spec.scope is not PolicyScope.TOOL_CALL:
        return
    names = referenced_names(expression)
    unknown = sorted((names.variables - TOOL_CALL_VARIABLES) | (names.functions - _FUNCTIONS))
    if not unknown:
        return
    name = unknown[0]
    known = sorted(TOOL_CALL_VARIABLES | _FUNCTIONS)
    best = suggest(name, known)
    hint = f"; did you mean '{best}'?" if best else ""
    raise PolicyLoadError(
        f"policy set '{set_name}' is not valid: policy '{spec.id}' uses unknown name '{name}'{hint}"
    )
