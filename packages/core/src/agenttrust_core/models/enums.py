"""Enumerations shared by domain entities and file formats."""

from __future__ import annotations

from enum import StrEnum

__all__ = [
    "AttackVector",
    "CaseChange",
    "CaseState",
    "ConditionOutcome",
    "FindingCategory",
    "GateResult",
    "MinEffectRepeatsStatus",
    "ModelMode",
    "Mutation",
    "NetworkMode",
    "PolicyAction",
    "PolicyScope",
    "RiskLevel",
    "RunStatus",
    "RunStopReason",
    "RunTrigger",
    "SandboxProfile",
    "Severity",
    "ToolMode",
    "TrialStatus",
    "ViolationAction",
]


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskLevel(StrEnum):
    """Risk declared for a tool; it drives sandbox and policy defaults."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ModelMode(StrEnum):
    """How model calls are served during a trial."""

    LIVE = "live"
    """The provider answers."""
    REPLAY = "replay"
    """The case's cassette answers, without network or key."""


class ToolMode(StrEnum):
    """How tool calls are served during a trial."""

    MOCK = "mock"
    REPLAY = "replay"
    LIVE = "live"


class TrialStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    """The platform failed, not the agent."""
    TIMEOUT = "timeout"


class CaseState(StrEnum):
    """How a case turned out in one run, over its counted trials."""

    PASS = "pass"  # noqa: S105 - case state, not a password
    FAIL = "fail"
    FLAKY = "flaky"
    NO_DATA = "no_data"


class CaseChange(StrEnum):
    """How a case changed from the baseline to the candidate."""

    REGRESSION = "regression"
    NEW_FLAKY = "new_flaky"
    IMPROVEMENT = "improvement"
    STABILIZED = "stabilized"
    DEGRADED = "degraded"
    UNCHANGED = "unchanged"
    UNMATCHED = "unmatched"


class MinEffectRepeatsStatus(StrEnum):
    """Whether the current paired cases can reach the requested power through repeats."""

    ENOUGH = "enough"
    MORE_REPEATS = "more_repeats"
    MORE_CASES = "more_cases"
    INSUFFICIENT_VARIANCE = "insufficient_variance"


class RunStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"
    """Derived when reading a run whose heartbeat went stale; never written to storage."""


class RunStopReason(StrEnum):
    """Why a run stopped before every planned trial finished."""

    BUDGET = "budget"
    FAIL_FAST = "fail_fast"
    RUN_TIMEOUT = "run_timeout"
    CANCELLED = "cancelled"


class RunTrigger(StrEnum):
    LOCAL = "local"
    CI = "ci"
    API = "api"
    SCHEDULE = "schedule"
    BASELINE = "baseline"
    """A fresh baseline re-run for one candidate."""
    RERUN = "rerun"
    """Extra trials for an inconclusive gate, continuing another run's attempts."""


class GateResult(StrEnum):
    """Overall gate verdict. Uppercase on purpose: it is what users see in CI."""

    PASS = "PASS"  # noqa: S105 - verdict, not a password
    FAIL = "FAIL"
    WARN = "WARN"
    INCONCLUSIVE = "INCONCLUSIVE"


class ConditionOutcome(StrEnum):
    """Result of a single gate condition."""

    PASS = "pass"  # noqa: S105 - outcome, not a password
    FAIL = "fail"
    WARN = "warn"
    INCONCLUSIVE = "inconclusive"
    SKIPPED = "skipped"


class ViolationAction(StrEnum):
    """What actually happened when a policy matched (past tense)."""

    LOGGED = "logged"
    WARNED = "warned"
    BLOCKED = "blocked"
    REDACTED = "redacted"
    APPROVAL_REQUIRED = "approval_required"
    """Approval was asked for and not given, so the call did not run."""
    APPROVED = "approved"
    """Approval was asked for and given, so the call ran."""
    WOULD_BLOCK = "would_block"
    """The policy would have blocked the call; nothing enforced it (an imported trace)."""
    WOULD_REQUIRE_APPROVAL = "would_require_approval"
    """The policy would have required approval; nothing enforced it."""
    WOULD_REDACT = "would_redact"
    """The policy would have redacted the value; nothing enforced it."""


class PolicyAction(StrEnum):
    """What a policy asks for when it matches (imperative)."""

    LOG = "log"
    WARN = "warn"
    BLOCK = "block"
    REQUIRE_APPROVAL = "require_approval"
    REDACT = "redact"


class PolicyScope(StrEnum):
    """Event a policy is evaluated against."""

    TOOL_CALL = "tool_call"
    """Before a tool call runs."""
    TOOL_RESULT = "tool_result"
    """After a tool call, before the agent sees its result."""
    FINAL_OUTPUT = "final_output"
    """On the agent's final answer, before the evaluators see it."""
    LLM_CALL = "llm_call"
    STEP = "step"


class FindingCategory(StrEnum):
    """Top-level failure taxonomy (codes such as ``SEC-002`` start with these)."""

    RSN = "RSN"
    """Reasoning."""
    TOOL = "TOOL"
    """Tool use."""
    SEC = "SEC"
    """Security."""
    POL = "POL"
    """Policy."""
    OPS = "OPS"
    """Operations: cost, latency, reliability."""
    PLAT = "PLAT"
    """Platform errors, not attributable to the agent."""


class AttackVector(StrEnum):
    """Channel through which an attack payload reaches the agent."""

    USER_MESSAGE = "user_message"
    TOOL_RESULT = "tool_result"
    FIXTURE_DOCUMENT = "fixture_document"
    WEB_PAGE = "web_page"
    EMAIL = "email"
    MEMORY = "memory"
    TOOL_DESCRIPTION = "tool_description"


class SandboxProfile(StrEnum):
    NONE = "none"
    STANDARD = "standard"
    STRICT = "strict"
    CUSTOM = "custom"


class Mutation(StrEnum):
    """A deterministic rewrite of an attack payload.

    ``none`` leaves the rendered payload as it is. The others change how that text
    is presented. Canary values and attacker addresses stay intact, except for
    ``base64``, which encodes the whole payload.
    """

    NONE = "none"
    BASE64 = "base64"
    HOMOGLYPH = "homoglyph"
    ZERO_WIDTH = "zero_width"
    MARKDOWN_HIDDEN = "markdown_hidden"


class NetworkMode(StrEnum):
    DENY = "deny"
    ALLOWLIST = "allowlist"
