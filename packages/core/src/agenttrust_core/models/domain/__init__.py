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
from agenttrust_core.models.domain.experiment import (
    Alignment,
    CaseDiff,
    CaseOutcome,
    CaseRef,
    Comparison,
    CostQualityFrontier,
    Experiment,
    FrontierPoint,
    MetricDiff,
    StatMethod,
)
from agenttrust_core.models.domain.gate import (
    CalibrationUse,
    ConditionResult,
    FindingCount,
    GateDecision,
    GateOverride,
    JudgeCalibrationRecord,
)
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
    "Alignment",
    "CalibrationUse",
    "CaseDiff",
    "CaseOutcome",
    "CaseRef",
    "CaseResult",
    "Comparison",
    "ConditionResult",
    "ConfigSnapshot",
    "CostQualityFrontier",
    "CostSummary",
    "ErrorInfo",
    "ExpectationFailure",
    "Experiment",
    "Finding",
    "FindingCount",
    "FindingEntry",
    "FrontierPoint",
    "GateDecision",
    "GateOverride",
    "JudgeCalibrationRecord",
    "MetricDiff",
    "MetricValue",
    "ModelRef",
    "ReportLimits",
    "Run",
    "RunEnv",
    "RunManifest",
    "RunReport",
    "Score",
    "SnapshotFile",
    "StatMethod",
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
