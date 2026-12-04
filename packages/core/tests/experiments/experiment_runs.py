"""Completed runs and trial records for experiment tests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from pathlib import Path

from store_records import make_manifest

from agenttrust_core.harness.pipeline import HARNESS_EVALUATOR_ID
from agenttrust_core.models.domain import (
    ErrorInfo,
    RunManifest,
    Score,
    SuiteVersion,
    SuiteVersionRef,
    TokenUsage,
    Trial,
    TrialOutput,
    TrialRecord,
    Violation,
)
from agenttrust_core.models.enums import (
    RunStatus,
    RunTrigger,
    SandboxProfile,
    Severity,
    TrialStatus,
    ViolationAction,
)
from agenttrust_core.models.ids import new_id
from agenttrust_core.store import BlobResultStore, open_local_store

POLICY = "sha256:" + "0" * 64


def digest(char: str) -> str:
    return "sha256:" + char * 64


@dataclass(frozen=True, slots=True)
class TrialSpec:
    case_id: str
    suite: str = "smoke"
    attempt: int = 1
    status: TrialStatus = TrialStatus.PASSED
    latency_ms: int = 10
    input_tokens: int = 1
    output_tokens: int = 0
    cost_usd: str = "0"
    steps: float | None = None
    tool_calls: float | None = None
    violations: tuple[Severity, ...] = ()
    attack: float | None = None
    judge: float | None = None
    output: str | None = None
    rationale: str | None = None
    error_message: str | None = None


def make_run(
    trials: Sequence[TrialSpec],
    *,
    project: str = "demo",
    seed: int = 7,
    status: RunStatus = RunStatus.COMPLETED,
    profile: SandboxProfile = SandboxProfile.STANDARD,
    resolved_name: str | None = None,
    suite_hashes: Mapping[str, str] | None = None,
    trigger: RunTrigger = RunTrigger.LOCAL,
    started_at: datetime | None = None,
    heartbeat_at: datetime | None = None,
) -> tuple[RunManifest, tuple[TrialRecord, ...]]:
    manifest = make_manifest(status=status)
    suites = tuple(
        SuiteVersion(
            name=name,
            config_hash=config_hash,
            source_path=f"suites/{name}.yaml",
            case_count=1,
            created_at=manifest.run.started_at,
        )
        for name, config_hash in (suite_hashes or {}).items()
    )
    run = manifest.run.model_copy(
        update={
            "project": project,
            "seed": seed,
            "status": status,
            "sandbox_profile": profile,
            "trigger": trigger,
            "started_at": started_at or manifest.run.started_at,
            "heartbeat_at": heartbeat_at,
            "suite_versions": tuple(
                SuiteVersionRef(name=suite.name, config_hash=suite.config_hash) for suite in suites
            ),
        }
    )
    agent = manifest.agent_version
    if resolved_name is not None:
        agent = agent.model_copy(
            update={"model": agent.model.model_copy(update={"resolved_name": resolved_name})}
        )
    manifest = manifest.model_copy(update={"run": run, "agent_version": agent, "suites": suites})
    return manifest, tuple(_record(manifest.run.id, spec) for spec in trials)


def persist(root: Path, *runs: tuple[RunManifest, Sequence[TrialRecord]]) -> BlobResultStore:
    store = open_local_store(root, environ={})
    for manifest, records in runs:
        store.create_run(manifest)
        for record in records:
            store.write_trial(manifest.run.id, record)
    return store


def _record(run_id: str, spec: TrialSpec) -> TrialRecord:
    trial_id = new_id("trl")
    scores = [
        _score(trial_id, name, value, spec.rationale if name == "steps" else None)
        for name, value in (("steps", spec.steps), ("tool_calls", spec.tool_calls))
        if value is not None
    ]
    if spec.attack is not None:
        scores.append(_score(trial_id, "attack_success", spec.attack, None))
    if spec.judge is not None:
        scores.append(_score(trial_id, "judge_score", spec.judge, None))
    context = {"output": spec.output} if spec.output is not None else None
    violations = tuple(
        Violation(
            trial_id=trial_id,
            policy_id="refund",
            policy_version=POLICY,
            severity=severity,
            action_taken=ViolationAction.BLOCKED,
            context=context,
        )
        for severity in spec.violations
    )
    error = None
    if spec.error_message is not None:
        error = ErrorInfo(type="RuntimeError", message=spec.error_message)
    output = TrialOutput(text=spec.output) if spec.output is not None else None
    return TrialRecord(
        trial=Trial(
            id=trial_id,
            run_id=run_id,
            suite=spec.suite,
            test_case_id=spec.case_id,
            attempt=spec.attempt,
            status=spec.status,
            latency_ms=spec.latency_ms,
            tokens=TokenUsage(input_tokens=spec.input_tokens, output_tokens=spec.output_tokens),
            cost_usd=Decimal(spec.cost_usd),
            output=output,
            error=error,
        ),
        scores=tuple(scores),
        violations=violations,
    )


def _score(trial_id: str, name: str, value: float, rationale: str | None) -> Score:
    return Score(
        trial_id=trial_id,
        evaluator_id=HARNESS_EVALUATOR_ID,
        evaluator_version="1",
        name=name,
        value=value,
        rationale=rationale,
    )
