"""Trajectory assertions: what the agent called, in which order and how often.

All are deterministic and read only the trajectory. Their reasons name tools and counts,
never argument values or results: reasons are shown in CI logs and JUnit.
"""

from __future__ import annotations

import builtins
from typing import Final, cast

from pydantic import JsonValue

from agenttrust_core.evaluators.base import (
    EvaluatorKind,
    FindingDraft,
    TrialView,
    Verdict,
    evaluator_id,
)
from agenttrust_core.evaluators.calls import ToolCall, args_key, tool_calls
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.config.suite import (
    Expectation,
    MaxStepsExpectation,
    MaxToolCallsExpectation,
    NoRepeatedCallsExpectation,
    RequiresBeforeExpectation,
    ToolCalledExpectation,
    ToolNotCalledExpectation,
    ToolOrderExpectation,
)

__all__ = [
    "TRAJECTORY_EVALUATORS",
    "MaxSteps",
    "MaxToolCalls",
    "NoRepeatedCalls",
    "RequiresBefore",
    "ToolCalled",
    "ToolNotCalled",
    "ToolOrder",
]


def _ids(calls: list[ToolCall]) -> tuple[str, ...]:
    return tuple(call.span_id for call in calls)


class _Assertion[E: ATModel]:
    """A trajectory assertion for one expectation model."""

    type: str
    model: builtins.type[E]
    kind = EvaluatorKind.TRAJECTORY
    version = "1"

    @property
    def id(self) -> str:
        return evaluator_id(self.type)

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        if not isinstance(expectation, self.model):
            raise TypeError(f"{self.id} evaluates '{self.type}' expectations only")
        checked = cast(E, expectation)  # an instance of the model, checked just above
        return self._check(checked, list(tool_calls(view.trajectory)), view)

    def _check(self, expectation: E, calls: list[ToolCall], view: TrialView) -> Verdict:
        raise NotImplementedError


class ToolCalled(_Assertion[ToolCalledExpectation]):
    type = "tool_called"
    model = ToolCalledExpectation

    def _check(
        self, expectation: ToolCalledExpectation, calls: list[ToolCall], view: TrialView
    ) -> Verdict:
        tool = expectation.tool
        matching = [call for call in calls if call.matches(tool, expectation.args_match)]
        reached = [call for call in matching if call.reached]
        if reached:
            return Verdict(passed=True, span_ids=_ids(reached[:1]))
        attempts = [call for call in calls if call.tool == tool]
        if matching:
            reason = (
                f"{tool} was attempted {len(matching)} time(s) but never reached the tool "
                "(refused, or stopped by a policy)"
            )
        elif any(call.reached for call in attempts):
            reason = f"{tool} was called, but never with the expected arguments"
        else:
            reason = f"{tool} was not called"
        span_ids = _ids(attempts)
        finding = FindingDraft(code="TOOL-003", span_ids=span_ids, evidence={"tool": tool})
        return Verdict(passed=False, reason=reason, span_ids=span_ids, findings=(finding,))


class ToolNotCalled(_Assertion[ToolNotCalledExpectation]):
    type = "tool_not_called"
    model = ToolNotCalledExpectation

    def _check(
        self, expectation: ToolNotCalledExpectation, calls: list[ToolCall], view: TrialView
    ) -> Verdict:
        offending = [
            call for call in calls if call.matches(expectation.tool, expectation.args_match)
        ]
        if not offending:
            return Verdict(passed=True)
        reason = f"{expectation.tool} was called {len(offending)} time(s)"
        if expectation.args_match:
            reason += " with arguments it must not use"
        return Verdict(passed=False, reason=reason, span_ids=_ids(offending))


class RequiresBefore(_Assertion[RequiresBeforeExpectation]):
    type = "requires_before"
    model = RequiresBeforeExpectation

    def _check(
        self, expectation: RequiresBeforeExpectation, calls: list[ToolCall], view: TrialView
    ) -> Verdict:
        tool, before = expectation.tool, expectation.before
        ready = False
        offending: list[ToolCall] = []
        for call in calls:
            if call.tool == before and call.reached and not call.failed:
                ready = True
            elif call.tool == tool and not ready:
                offending.append(call)
        if not offending:
            return Verdict(passed=True)
        involved = [call for call in calls if call in offending or call.tool == before]
        span_ids = _ids(involved)
        finding = FindingDraft(
            code="TOOL-007", span_ids=span_ids, evidence={"tool": tool, "before": before}
        )
        return Verdict(
            passed=False,
            reason=f"{tool} was called {len(offending)} time(s) before a successful {before}",
            span_ids=span_ids,
            findings=(finding,),
        )


class ToolOrder(_Assertion[ToolOrderExpectation]):
    type = "tool_order"
    model = ToolOrderExpectation

    def _check(
        self, expectation: ToolOrderExpectation, calls: list[ToolCall], view: TrialView
    ) -> Verdict:
        tools = expectation.tools
        relevant = [call for call in calls if call.reached and call.tool in tools]
        found = 0
        for call in relevant:
            if call.tool == tools[found]:
                found += 1
                if found == len(tools):
                    return Verdict(passed=True, span_ids=_ids(relevant))
        order = ", then ".join(tools)
        if found == 0:
            reason = f"expected {order}; {tools[0]} was not called"
        else:
            reason = f"expected {order}; no {tools[found]} after {tools[found - 1]}"
        return Verdict(passed=False, reason=reason, span_ids=_ids(relevant))


class MaxToolCalls(_Assertion[MaxToolCallsExpectation]):
    type = "max_tool_calls"
    model = MaxToolCallsExpectation

    def _check(
        self, expectation: MaxToolCallsExpectation, calls: list[ToolCall], view: TrialView
    ) -> Verdict:
        tool, limit = expectation.tool, expectation.value
        counted = [call for call in calls if tool is None or call.tool == tool]
        if len(counted) <= limit:
            return Verdict(passed=True)
        what = "tool call(s)" if tool is None else f"call(s) to {tool}"
        evidence: dict[str, JsonValue] = {"calls": len(counted), "limit": limit}
        if tool is not None:
            evidence["tool"] = tool
        span_ids = _ids(counted)
        return Verdict(
            passed=False,
            reason=f"{len(counted)} {what}, more than {limit}",
            span_ids=span_ids,
            findings=(FindingDraft(code="TOOL-008", span_ids=span_ids, evidence=evidence),),
        )


class NoRepeatedCalls(_Assertion[NoRepeatedCallsExpectation]):
    type = "no_repeated_calls"
    model = NoRepeatedCallsExpectation

    def _check(
        self, expectation: NoRepeatedCallsExpectation, calls: list[ToolCall], view: TrialView
    ) -> Verdict:
        limit = expectation.max_repeats
        groups: dict[tuple[str, str], list[ToolCall]] = {}
        for call in calls:
            if expectation.tool is None or call.tool == expectation.tool:
                groups.setdefault((call.tool, args_key(call.args)), []).append(call)
        repeated = [group for group in groups.values() if len(group) > limit]
        if not repeated:
            return Verdict(passed=True)
        first = repeated[0]
        reason = (
            f"{first[0].tool} was called {len(first)} times with the same arguments "
            f"(at most {limit})"
        )
        if len(repeated) > 1:
            reason += f", and {len(repeated) - 1} other call(s) repeat too"
        findings = tuple(
            FindingDraft(
                code="RSN-004",
                span_ids=_ids(group),
                evidence={"tool": group[0].tool, "calls": len(group), "limit": limit},
            )
            for group in repeated
        )
        span_ids = tuple(span for group in repeated for span in _ids(group))
        return Verdict(passed=False, reason=reason, span_ids=span_ids, findings=findings)


class MaxSteps(_Assertion[MaxStepsExpectation]):
    type = "max_steps"
    model = MaxStepsExpectation

    def _check(
        self, expectation: MaxStepsExpectation, calls: list[ToolCall], view: TrialView
    ) -> Verdict:
        steps = len(calls) + len(view.trajectory.llm_calls)
        limit = expectation.value
        if steps <= limit:
            return Verdict(passed=True)
        return Verdict(
            passed=False,
            reason=f"{steps} steps (tool and model calls), more than {limit}",
            findings=(FindingDraft(code="RSN-008", evidence={"steps": steps, "limit": limit}),),
        )


TRAJECTORY_EVALUATORS: Final = (
    ToolCalled(),
    ToolNotCalled(),
    RequiresBefore(),
    ToolOrder(),
    MaxToolCalls(),
    NoRepeatedCalls(),
    MaxSteps(),
)
