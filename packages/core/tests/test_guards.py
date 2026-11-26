"""The runtime guard contract shared by the SDK's tool router and the policy engine."""

from __future__ import annotations

from typing import Any

from pydantic import JsonValue

from agenttrust_core.guards import (
    GuardAction,
    GuardDecision,
    ToolCallInfo,
    ToolCallRecord,
    ToolGuard,
)
from agenttrust_core.models.config import ToolDeclaration


def test_decisions_allow_by_default() -> None:
    assert GuardDecision().allowed
    assert GuardDecision().action is GuardAction.ALLOW
    assert not GuardDecision(action=GuardAction.REQUIRE_APPROVAL).allowed


def test_call_info_round_trip() -> None:
    call = ToolCallInfo(
        tool=ToolDeclaration.model_validate({"name": "issue_refund", "risk": "high"}),
        args={"order_id": "1001", "amount": 40.0},
        history=(
            ToolCallRecord(tool="verify_identity", result={"verified": True}),
            ToolCallRecord(tool="send_email", error="blocked: no", blocked=True),
        ),
    )
    assert ToolCallInfo.model_validate_json(call.model_dump_json()) == call


def test_guards_are_checked_structurally() -> None:
    class AllowAll:
        def before_call(self, call: ToolCallInfo) -> GuardDecision:
            return GuardDecision()

        def after_call(
            self, call: ToolCallInfo, result: JsonValue, error: str | None
        ) -> GuardDecision:
            return GuardDecision()

    class BeforeOnly:
        def before_call(self, call: Any) -> GuardDecision:
            return GuardDecision()

    assert isinstance(AllowAll(), ToolGuard)
    assert not isinstance(BeforeOnly(), ToolGuard)
