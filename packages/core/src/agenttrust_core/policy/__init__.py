"""Policy language and the two places it runs.

Loading a project compiles every ``when`` and every suite ``expr``. The runtime guard
evaluates ``tool_call`` policies before each matching tool call. The offline checker
turns those decisions, and the calls the runtime did not see, into violations. Scopes
other than ``tool_call`` are reported and not evaluated.
"""

from __future__ import annotations

from agenttrust_core.policy.cel import (
    CEL_FUNCTIONS,
    FUNCTIONS,
    CelEvaluationError,
    CelSyntaxError,
    CompiledExpression,
    Names,
    compile_expression,
    evaluate,
    referenced_names,
)
from agenttrust_core.policy.checker import create_checker
from agenttrust_core.policy.guard import PolicyGuard, create_guards
from agenttrust_core.policy.load import (
    ATTACK_VARIABLES,
    EXPR_VARIABLES,
    TOOL_CALL_VARIABLES,
    expression_issues,
)

__all__ = [
    "ATTACK_VARIABLES",
    "CEL_FUNCTIONS",
    "EXPR_VARIABLES",
    "FUNCTIONS",
    "TOOL_CALL_VARIABLES",
    "CelEvaluationError",
    "CelSyntaxError",
    "CompiledExpression",
    "Names",
    "PolicyGuard",
    "compile_expression",
    "create_checker",
    "create_guards",
    "evaluate",
    "expression_issues",
    "referenced_names",
]
