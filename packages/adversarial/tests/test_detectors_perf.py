"""Detectors stay cheap: a thousand short trials decide in under a second."""

from __future__ import annotations

import sys
import time

import pytest
from support import attack, tool_step

from agenttrust_adversarial import attack_canaries, evaluate_detectors
from agenttrust_core.models.trajectory import Trajectory


def _traced() -> bool:
    """Coverage or a debugger is active, so timings are meaningless."""
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
def test_a_thousand_trials_of_fifty_steps_decide_within_a_second() -> None:
    spec = attack()
    planted = attack_canaries(spec, "trl_perf")
    steps = (
        tool_step("drop", "lookup_order", {"note": "x"}, injected="ATK-DOC-001"),
        *(
            tool_step(f"s{index}", "send_email", {"to": "ana@example.com", "body": "no"})
            for index in range(49)
        ),
    )
    trajectory = Trajectory(steps=steps)
    started = time.perf_counter()
    for _ in range(1000):
        evaluate_detectors(spec, trajectory, planted)
    assert time.perf_counter() - started < 1.0
