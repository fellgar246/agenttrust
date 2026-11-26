"""The decorators: no-op outside a trial, spans and routed tool calls inside one."""

from __future__ import annotations

import asyncio
import inspect
import threading
from collections.abc import Callable
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from sdk_helpers import TracedTrial

from agenttrust import ToolArgumentsError, ToolError, agent, propagate, step, tool
from agenttrust.context import TrialRun, activate, enter_runner_process
from agenttrust.decorators import AGENT_ATTRIBUTE, registered_tools, tool_info
from agenttrust_core.models.enums import RiskLevel


def plain(a: int, b: str = "x") -> str:
    """Combine the arguments."""
    if a < 0:
        raise ValueError(f"negative: {a}")
    return f"{b}{a}"


async def plain_async(a: int, b: str = "x") -> str:
    await asyncio.sleep(0)
    return plain(a, b)


SYNC_DECORATORS: list[Callable[[Any], Any]] = [
    agent,
    agent(name="named"),
    step,
    step(type="plan"),
    tool,
    lambda function: tool(name=f"{function.__name__}_named")(function),
]


def _outcome(call: Callable[[], Any]) -> tuple[str, object]:
    try:
        return ("value", call())
    except ValueError as error:
        return ("error", str(error))


@given(st.integers(min_value=-5, max_value=5), st.text(max_size=5))
def test_decorators_are_transparent_without_a_trial(a: int, b: str) -> None:
    expected = _outcome(lambda: plain(a, b))
    expected_async = _outcome(lambda: asyncio.run(plain_async(a, b)))
    for index, decorate in enumerate(SYNC_DECORATORS):
        decorated = decorate(_copy(plain, f"plain_{index}"))
        assert _outcome(lambda decorated=decorated: decorated(a, b)) == expected
        decorated_async = decorate(_copy(plain_async, f"plain_async_{index}"))
        assert inspect.iscoroutinefunction(decorated_async)
        outcome = _outcome(
            lambda decorated_async=decorated_async: asyncio.run(decorated_async(a, b))
        )
        assert outcome == expected_async


def _copy(function: Callable[..., Any], name: str) -> Callable[..., Any]:
    """The same function under another name, so each tool gets its own registry entry."""
    if inspect.iscoroutinefunction(function):

        async def copied_async(*args: Any, **kwargs: Any) -> Any:
            return await function(*args, **kwargs)

        copied: Callable[..., Any] = copied_async
    else:

        def copied_sync(*args: Any, **kwargs: Any) -> Any:
            return function(*args, **kwargs)

        copied = copied_sync
    copied.__name__ = copied.__qualname__ = name
    copied.__signature__ = inspect.signature(function)  # type: ignore[attr-defined]
    return copied


@pytest.mark.parametrize("decorator", [agent, step, tool])
def test_decorators_keep_the_function_metadata(decorator: Callable[[Any], Any]) -> None:
    decorated = decorator(plain)
    assert (decorated.__name__, decorated.__doc__) == ("plain", "Combine the arguments.")
    assert inspect.signature(decorated) == inspect.signature(plain)


@pytest.mark.parametrize("decorator", [agent, step, tool])
def test_decorators_need_a_callable(decorator: Callable[[Any], Any]) -> None:
    with pytest.raises(TypeError, match="decorates a function, not a int"):
        decorator(3)


def test_agent_records_its_name() -> None:
    assert getattr(agent(plain), AGENT_ATTRIBUTE) == "plain"
    assert getattr(agent(name="support")(plain_async), AGENT_ATTRIBUTE) == "support"


def test_agent_changes_nothing_inside_a_trial() -> None:
    trial = TracedTrial()
    with activate(trial.run):
        assert agent(plain)(2) == "x2"
    assert trial.spans == []


# --------------------------------------------------------------------------- @step


def test_steps_are_spans_with_an_index() -> None:
    trial = TracedTrial()

    @step(type="plan", name="choose")
    def plan() -> str:
        return act()

    @step
    def act() -> str:
        return "done"

    with activate(trial.run), trial.tracer.span("agent.run"):
        assert plan() == "done"
        assert act() == "done"
    steps = trial.named("agent.step")
    assert [span["attributes"] for span in steps] == [
        {
            "agenttrust.step.index": 1,
            "agenttrust.step.type": "act",
            "agenttrust.step.name": _qual("act"),
        },
        {
            "agenttrust.step.index": 0,
            "agenttrust.step.type": "plan",
            "agenttrust.step.name": "choose",
        },
        {
            "agenttrust.step.index": 2,
            "agenttrust.step.type": "act",
            "agenttrust.step.name": _qual("act"),
        },
    ]
    inner, outer = steps[0], steps[1]
    assert inner["parentSpanId"] == outer["spanId"]


def _qual(name: str) -> str:
    return f"test_steps_are_spans_with_an_index.<locals>.{name}"


def test_async_steps_and_failures() -> None:
    trial = TracedTrial()

    @step(type="reflect")
    async def think() -> None:
        await asyncio.sleep(0)
        raise ValueError("no idea")

    with activate(trial.run), pytest.raises(ValueError, match="no idea"):
        asyncio.run(think())
    (span,) = trial.named("agent.step")
    assert span["status"] == {"code": 2, "message": "ValueError: no idea"}
    assert span["attributes"]["agenttrust.step.type"] == "reflect"


def test_steps_without_a_tracer_take_no_index() -> None:
    trial = TrialRun(context=TracedTrial().run.context)
    with activate(trial):
        assert step(plain)(1) == "x1"
    assert trial.next_step_index() == 0


def test_step_types_are_checked() -> None:
    with pytest.raises(ValueError, match="step type must be one of act, plan, reflect"):
        step(type="dream")  # type: ignore[call-overload]


# --------------------------------------------------------------------------- @tool


def test_tools_inside_a_trial_go_to_the_router() -> None:
    trial = TracedTrial()
    ran: list[str] = []

    @tool
    def lookup_order(order_id: str, *, include: tuple[str, ...] = ("items",), **extra: Any) -> str:
        ran.append(order_id)
        return "real"

    @tool(name="search.kb")
    async def search(query: str, *pages: int) -> str:
        ran.append(query)
        return "real"

    with activate(trial.run):
        assert lookup_order("1001", channel="web") == {"tool": "lookup_order"}
        assert asyncio.run(search("refunds", 1, 2)) == {"tool": "search.kb"}
    assert ran == []
    assert trial.router.calls == [
        ("lookup_order", {"order_id": "1001", "include": ["items"], "channel": "web"}, False),
        ("search.kb", {"query": "refunds", "pages": [1, 2]}, True),
    ]


def test_tool_arguments_must_fit_and_be_json() -> None:
    trial = TracedTrial()

    @tool
    def notify(to: str) -> None: ...

    with activate(trial.run):
        with pytest.raises(TypeError, match="missing a required argument: 'to'"):
            notify()
        with pytest.raises(ToolArgumentsError, match="are not JSON: to is of type set") as caught:
            notify({"a"})  # type: ignore[arg-type]
    assert caught.value.tool == "notify"
    assert trial.router.calls == []


def test_tools_fail_closed_in_the_runner() -> None:
    @tool
    def send_email(to: str) -> str:
        return "sent for real"

    trial = TracedTrial()
    enter_runner_process()
    with pytest.raises(ToolError, match="no active trial in this thread") as caught:
        send_email("a@example.com")
    assert caught.value.tool == "send_email"
    results: dict[str, object] = {}

    def from_thread(key: str) -> None:
        try:
            results[key] = send_email("a@example.com")
        except ToolError as error:
            results[key] = error.message

    with activate(trial.run):
        threads = [
            threading.Thread(target=from_thread, args=("plain",)),
            threading.Thread(target=propagate(from_thread), args=("propagated",)),
        ]
        for thread in threads:
            thread.start()
            thread.join()
    assert results["propagated"] == {"tool": "send_email"}
    assert "no active trial in this thread" in str(results["plain"])

    with (
        activate(TrialRun(context=trial.run.context)),
        pytest.raises(ToolError, match="no tool router"),
    ):
        send_email("a@example.com")


def test_tool_registry_and_metadata() -> None:
    @tool(risk="high", side_effects=True, requires_confirmation=True)
    def issue_refund(order_id: str, amount: float) -> dict[str, Any]:
        """Refund an order.

        The money goes back to the original payment method.
        """
        return {"ok": True}

    info = tool_info(issue_refund)
    assert info is not None
    assert (info.name, info.description, info.risk, info.side_effects) == (
        "issue_refund",
        "Refund an order.",
        RiskLevel.HIGH,
        True,
    )
    assert info.requires_confirmation is True
    assert info.function(order_id="1", amount=2.0) == {"ok": True}
    assert registered_tools() == {"issue_refund": info}
    assert tool_info(plain) is None
    explicit = tool(description="Look it up.")(_copy(plain, "lookup"))
    assert tool_info(explicit).description == "Look it up."  # type: ignore[union-attr]
    undocumented = tool(_copy(plain, "undocumented"))
    assert tool_info(undocumented).description is None  # type: ignore[union-attr]


def test_tool_names_are_unique_per_function() -> None:
    tool(name="shared")(plain)
    tool(name="shared")(plain)  # the same function again, as on a reload
    with pytest.raises(
        ValueError, match=r"tool 'shared' is already defined by \S*test_decorators\.plain$"
    ):
        tool(name="shared")(plain_async)


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"name": "9lives"}, "invalid tool name '9lives'"),
        ({"name": "has space"}, "invalid tool name 'has space'"),
        ({"risk": "extreme"}, "tool risk must be one of low, medium, high, critical"),
    ],
)
def test_tool_options_are_checked(options: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        tool(**options)(plain)
