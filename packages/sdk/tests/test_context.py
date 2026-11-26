"""The trial context: local contexts, the active trial, tasks and threads."""

from __future__ import annotations

import asyncio
import dataclasses
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agenttrust import AgentContext, current_context, propagate
from agenttrust.context import TrialRun, activate, active_trial


def _trial(trial_id: str = "trl_1") -> TrialRun:
    return TrialRun(context=AgentContext(seed=1, workdir=Path("/work"), trial_id=trial_id))


def test_local_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    ctx = AgentContext.local(fixtures={"orders": "fixtures/orders.json"})
    assert (ctx.seed, ctx.workdir, ctx.run_id, ctx.trial_id) == (0, tmp_path, None, None)
    assert ctx.fixtures == {"orders": Path("fixtures/orders.json")}
    assert not ctx.in_trial
    assert AgentContext.local(workdir="elsewhere").workdir == Path("elsewhere")
    with pytest.raises(dataclasses.FrozenInstanceError):
        ctx.seed = 2  # type: ignore[misc]
    with pytest.raises(TypeError):
        ctx.fixtures["new"] = Path()  # type: ignore[index]


@given(st.integers(min_value=0, max_value=2**63 - 1))
def test_random_is_reproducible(seed: int) -> None:
    first, second = AgentContext.local(seed=seed), AgentContext.local(seed=seed)
    assert [first.random.random() for _ in range(3)] == [second.random.random() for _ in range(3)]


@pytest.mark.parametrize("seed", [-1, True, "7", 1.0])
def test_seed_must_be_a_non_negative_integer(seed: Any) -> None:
    with pytest.raises(ValueError, match="seed must be a non-negative integer"):
        AgentContext.local(seed=seed)


def test_nothing_is_active_outside_a_trial() -> None:
    assert active_trial() is None
    assert current_context() is None


def test_activate_nests_and_resets() -> None:
    outer, inner = _trial("trl_outer"), _trial("trl_inner")
    with activate(outer):
        assert current_context() is outer.context
        with activate(inner):
            assert active_trial() is inner
        assert active_trial() is outer
    assert active_trial() is None


def test_activate_resets_after_an_error() -> None:
    with pytest.raises(RuntimeError), activate(_trial()):
        raise RuntimeError
    assert active_trial() is None


def test_tasks_inherit_the_trial() -> None:
    trial = _trial()

    async def agent() -> list[TrialRun | None]:
        async def task() -> TrialRun | None:
            await asyncio.sleep(0)
            return active_trial()

        return list(await asyncio.gather(task(), task()))

    with activate(trial):
        assert asyncio.run(agent()) == [trial, trial]


def test_threads_need_propagate() -> None:
    trial = _trial()
    seen: dict[str, TrialRun | None] = {}

    def look(key: str) -> None:
        seen[key] = active_trial()

    with activate(trial):
        plain = threading.Thread(target=look, args=("plain",))
        bound = threading.Thread(target=propagate(look), args=("bound",))
        for thread in (plain, bound):
            thread.start()
            thread.join()
    assert seen == {"plain": None, "bound": trial}


def test_propagated_functions_run_in_several_threads_at_once() -> None:
    trial = _trial()
    barrier = threading.Barrier(4)

    def look() -> TrialRun | None:
        barrier.wait(timeout=5)
        return active_trial()

    with activate(trial):
        bound = propagate(look)
    assert bound.__name__ == "look"
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = [future.result() for future in [pool.submit(bound) for _ in range(4)]]
    assert results == [trial] * 4
    assert active_trial() is None
