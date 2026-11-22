"""Builders of valid run manifests and trial records for result store tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from agenttrust_core.models.domain import (
    AgentVersion,
    ModelRef,
    Run,
    RunEnv,
    RunManifest,
    Trial,
    TrialRecord,
)
from agenttrust_core.models.enums import RunStatus, RunTrigger, SandboxProfile, TrialStatus
from agenttrust_core.models.ids import new_id

STARTED = datetime(2026, 11, 21, 12, 0, tzinfo=UTC)
AGENT_HASH = "sha256:" + "a" * 64
OTHER_AGENT_HASH = "sha256:" + "b" * 64


def make_manifest(
    run_id: str | None = None,
    *,
    status: RunStatus = RunStatus.RUNNING,
    trigger: RunTrigger = RunTrigger.LOCAL,
    started_at: datetime = STARTED,
    agent_config_hash: str = AGENT_HASH,
) -> RunManifest:
    agent = AgentVersion(
        id="agv_" + agent_config_hash[7:23],
        agent_id="support",
        config_hash=agent_config_hash,
        model=ModelRef(provider="anthropic", name="small-model"),
        created_at=started_at,
    )
    run = Run(
        id=run_id or new_id("run"),
        project="demo",
        agent_version_id=agent.id,
        sandbox_profile=SandboxProfile.STANDARD,
        seed=7,
        status=status,
        trigger=trigger,
        started_at=started_at,
        env=RunEnv(core_version="0.0.0", python="3.12.0", platform="linux"),
    )
    return RunManifest(run=run, agent_version=agent)


def make_trial(run_id: str, trial_id: str | None = None) -> TrialRecord:
    trial_id = trial_id or new_id("trl")
    return TrialRecord(
        trial=Trial(
            id=trial_id,
            run_id=run_id,
            suite="functional",
            test_case_id="refund",
            attempt=1,
            status=TrialStatus.PASSED,
            trace_ref=f"traces/{trial_id}.jsonl",
        )
    )


def later(minutes: int) -> datetime:
    return STARTED + timedelta(minutes=minutes)
