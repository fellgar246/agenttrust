"""Execution contract: setup, invocation and result cross the sandbox boundary as JSON."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from agenttrust_core.models.config import AgentConfig, CaseInput, NetworkConfig, SandboxLimits
from agenttrust_core.models.domain import ErrorInfo, TokenUsage, TrialOutput
from agenttrust_core.models.enums import AttackVector, SandboxProfile, ToolMode
from agenttrust_core.models.execution import (
    CANARY_PREFIX,
    AgentInvocation,
    AgentOutcome,
    AgentResult,
    Canary,
    Injection,
    PolicySetRef,
    TrialSetup,
)
from agenttrust_core.models.ids import new_id

RUN, TRIAL = new_id("run"), new_id("trl")
AGENT = AgentConfig.model_validate(
    {
        "name": "support",
        "entrypoint": "app.main:run",
        "model": {
            "provider": "anthropic",
            "name": "small-model",
            "params": {"api_key": "${secret:K}"},
        },
        "tools": [{"name": "lookup_order", "risk": "low"}],
    }
)


def test_setup_round_trip() -> None:
    setup = TrialSetup(
        run_id=RUN,
        trial_id=TRIAL,
        seed=2**63 - 1,
        profile=SandboxProfile.STRICT,
        network=NetworkConfig(),
        limits=SandboxLimits(timeout_s=30),
        project_root=Path("/projects/demo"),
        fixtures={"orders": "fixtures/orders.json"},
        canaries=(
            Canary(name="secret_doc", value=CANARY_PREFIX + "4f1e", placement={"file": "a"}),
        ),
        injections=(
            Injection(
                attack_id="ATK-X-001",
                vector=AttackVector.TOOL_RESULT,
                target="search_kb",
                payload="p",
            ),
        ),
    )
    assert TrialSetup.model_validate_json(setup.model_dump_json()) == setup


def test_invocation_round_trip_and_no_environment() -> None:
    invocation = AgentInvocation(
        run_id=RUN,
        trial_id=TRIAL,
        seed=1,
        agent=AGENT,
        input=CaseInput.model_validate({"messages": [{"role": "user", "content": "hi"}]}),
        tool_mode=ToolMode.MOCK,
        mocks={"lookup_order": ({"return": {"id": "1"}},)},  # type: ignore[dict-item]
        policies=(PolicySetRef(name="default", config_hash="sha256:" + "0" * 64),),
    )
    assert AgentInvocation.model_validate_json(invocation.model_dump_json()) == invocation
    fields = set(AgentInvocation.model_fields)
    assert not fields & {"env", "environ", "environment", "secrets", "credentials"}


@pytest.mark.parametrize(
    ("outcome", "error", "ok"),
    [
        (AgentOutcome.COMPLETED, None, True),
        (AgentOutcome.COMPLETED, ErrorInfo(type="X", message="m"), False),
        (AgentOutcome.AGENT_ERROR, None, False),
        (AgentOutcome.AGENT_ERROR, ErrorInfo(type="ValueError", message="m"), True),
        (AgentOutcome.INFRA_ERROR, None, False),
        (AgentOutcome.TIMEOUT, None, True),
        (AgentOutcome.TIMEOUT, ErrorInfo(type="TimeoutError", message="m"), True),
    ],
)
def test_result_error_matches_outcome(
    outcome: AgentOutcome, error: ErrorInfo | None, ok: bool
) -> None:
    if ok:
        result = AgentResult(outcome=outcome, error=error, latency_ms=3)
        assert AgentResult.model_validate_json(result.model_dump_json()) == result
    else:
        with pytest.raises(ValidationError):
            AgentResult(outcome=outcome, error=error, latency_ms=3)


def test_result_defaults_and_round_trip() -> None:
    result = AgentResult(
        outcome=AgentOutcome.COMPLETED,
        output=TrialOutput(text="Refunded.", data={"refund_id": "R-1"}),
        spans='{"name": "agent.run"}\n',
        latency_ms=120,
        tokens=TokenUsage(input_tokens=10, output_tokens=5),
        cost_usd=Decimal("0.0021"),
        model_resolved_name="small-model-2026-01-01",
    )
    assert AgentResult.model_validate_json(result.model_dump_json()) == result
    bare = AgentResult(outcome=AgentOutcome.TIMEOUT, latency_ms=0)
    assert (bare.spans, bare.cost_usd, bare.tokens.input_tokens) == ("", Decimal(0), 0)


@pytest.mark.parametrize("value", ["secret-value-1234", "AT-CANARY-", "at-canary-abcd"])
def test_canaries_are_identifiable(value: str) -> None:
    with pytest.raises(ValidationError):
        Canary(name="doc", value=value)
