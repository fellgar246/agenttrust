"""Policy language: CEL expressions and the checks that run when a project loads.

The runtime guard and the offline checker are built on the same compiler. Loading a
project compiles every ``when`` and every suite ``expr`` and rejects names that are
not in that expression's context.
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
from agenttrust_core.policy.load import (
    EXPR_VARIABLES,
    TOOL_CALL_VARIABLES,
    expression_issues,
)

__all__ = [
    "CEL_FUNCTIONS",
    "EXPR_VARIABLES",
    "FUNCTIONS",
    "TOOL_CALL_VARIABLES",
    "CelEvaluationError",
    "CelSyntaxError",
    "CompiledExpression",
    "Names",
    "compile_expression",
    "evaluate",
    "expression_issues",
    "referenced_names",
]
