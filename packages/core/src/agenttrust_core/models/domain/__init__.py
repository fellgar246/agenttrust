"""Domain entities and the persistence envelopes stored under ``.agenttrust/``.

Entities describe what happened: runs, trials, scores, findings and gate decisions.
The envelopes (``RunManifest``, ``TrialRecord``) are the on-disk format of the local
result store.
"""

from agenttrust_core.models.domain.agent import (
    AgentVersion,
    AgentVersionId,
    ModelRef,
    SuiteVersion,
    SuiteVersionRef,
    ToolSpec,
)
from agenttrust_core.models.domain.case import TestCase
from agenttrust_core.models.domain.gate import ConditionResult, Experiment, GateDecision
from agenttrust_core.models.domain.persistence import (
    ConfigSnapshot,
    RunManifest,
    SnapshotFile,
    TrialRecord,
    VariableUse,
)
from agenttrust_core.models.domain.report import (
    CaseResult,
    ExpectationFailure,
    FindingEntry,
    ReportLimits,
    RunReport,
    SuiteResult,
    TrialResult,
    ViolationEntry,
)
from agenttrust_core.models.domain.results import (
    FINDING_CODE_PATTERN,
    ErrorInfo,
    Finding,
    Score,
    TokenUsage,
    Trial,
    TrialOutput,
    Violation,
)
from agenttrust_core.models.domain.run import CostSummary, MetricValue, Run, RunEnv, TrialCounts

__all__ = [
    "FINDING_CODE_PATTERN",
    "AgentVersion",
    "AgentVersionId",
    "CaseResult",
    "ConditionResult",
    "ConfigSnapshot",
    "CostSummary",
    "ErrorInfo",
    "ExpectationFailure",
    "Experiment",
    "Finding",
    "FindingEntry",
    "GateDecision",
    "MetricValue",
    "ModelRef",
    "ReportLimits",
    "Run",
    "RunEnv",
    "RunManifest",
    "RunReport",
    "Score",
    "SnapshotFile",
    "SuiteResult",
    "SuiteVersion",
    "SuiteVersionRef",
    "TestCase",
    "TokenUsage",
    "ToolSpec",
    "Trial",
    "TrialCounts",
    "TrialOutput",
    "TrialRecord",
    "TrialResult",
    "VariableUse",
    "Violation",
    "ViolationEntry",
]
