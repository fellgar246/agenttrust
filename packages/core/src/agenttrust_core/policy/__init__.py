"""Policy language and the two places it runs.

Loading a project compiles every ``when`` and every suite ``expr``. The runtime guard
evaluates ``tool_call`` policies before each matching tool call and ``tool_result``
policies on its answer, before the agent sees it. Once the agent returned, the harness
asks it about ``final_output`` policies, before the evaluators see the answer. The
offline checker turns those decisions, and what the runtime did not see, into
violations. Other scopes are reported and not evaluated.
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
    EVALUATED_SCOPES,
    EXPR_VARIABLES,
    FINAL_OUTPUT_VARIABLES,
    TOOL_CALL_VARIABLES,
    TOOL_RESULT_VARIABLES,
    expression_issues,
)

__all__ = [
    "ATTACK_VARIABLES",
    "CEL_FUNCTIONS",
    "EVALUATED_SCOPES",
    "EXPR_VARIABLES",
    "FINAL_OUTPUT_VARIABLES",
    "FUNCTIONS",
    "TOOL_CALL_VARIABLES",
    "TOOL_RESULT_VARIABLES",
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
