"""From the runner request to what the agent sees, and from its output to the trial's."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from factories import json_values
from hypothesis import given
from hypothesis import strategies as st
from sdk_helpers import SECRET_DOC, runner_request

from agenttrust import AgentOutput, Message
from agenttrust._conversions import (
    InvalidAgentOutputError,
    agent_input,
    trial_output,
    trial_run,
)
from agenttrust_core.models.config import CaseInput
from agenttrust_core.models.domain import TrialOutput
from agenttrust_core.models.enums import ToolMode

messages = st.lists(
    st.fixed_dictionaries(
        {"role": st.sampled_from(["user", "assistant", "system", "tool"]), "content": st.text()}
    ),
    min_size=1,
    max_size=4,
)


@given(messages, st.dictionaries(st.text(max_size=8), json_values, max_size=3))
def test_agent_input_keeps_the_case_input(
    items: list[dict[str, str]], context: dict[str, Any]
) -> None:
    case = CaseInput.model_validate({"messages": items, "context": context})
    inp = agent_input(case)
    assert inp.messages == tuple(Message(item["role"], item["content"]) for item in items)  # type: ignore[arg-type]
    assert dict(inp.context) == context


def test_trial_context_comes_from_the_request() -> None:
    request = runner_request()
    trial = trial_run(request)
    ctx = trial.context
    assert ctx.tools is trial.tools
    assert ctx.tools.mode is ToolMode.MOCK
    invocation = request.invocation
    assert (ctx.run_id, ctx.trial_id, ctx.seed) == (
        invocation.run_id,
        invocation.trial_id,
        invocation.seed,
    )
    assert ctx.workdir == Path("/work")
    assert ctx.fixtures == {"orders": Path("/fixtures/orders.json")}
    assert ctx.in_trial


def test_canaries_are_not_exposed() -> None:
    trial = trial_run(runner_request(), canaries={"secret_doc": SECRET_DOC})
    assert trial.canaries == {"secret_doc": SECRET_DOC}
    ctx = trial.context
    visible = [repr(ctx), repr(trial)]
    visible += [repr(getattr(ctx, name)) for name in dir(ctx) if not name.startswith("__")]
    assert not any(SECRET_DOC in text for text in visible)
    with pytest.raises(TypeError):
        trial.canaries["other"] = SECRET_DOC  # type: ignore[index]


@given(st.text() | st.none(), json_values)
def test_agent_output_becomes_the_trial_output(answer: str | None, data: Any) -> None:
    output = trial_output(AgentOutput(final_answer=answer, data=data))
    assert output == TrialOutput(text=answer, data=data)


@pytest.mark.parametrize(
    ("value", "expected"),
    [(None, None), ("Done.", TrialOutput(text="Done."))],
)
def test_shorthand_outputs(value: object, expected: TrialOutput | None) -> None:
    assert trial_output(value) == expected


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ({"answer": "x"}, "the agent returned a dict; return an AgentOutput, a str"),
        (AgentOutput(data={"when": {1, 2}}), r"not valid: data\['when'\] is of type set"),  # type: ignore[dict-item]
    ],
)
def test_invalid_outputs(value: object, message: str) -> None:
    with pytest.raises(InvalidAgentOutputError, match=message):
        trial_output(value)
