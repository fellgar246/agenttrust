"""How long a trial takes to start in a container.

Opt-in (``pytest -m docker``). The time covers opening the session, starting the
container and the runner, and getting the result of a runner that does nothing else.
``standard`` must start in under 2 s at p95 when ``CI`` is ``true``. ``strict`` is
recorded and only has to stay under the sanity limit.
"""

from __future__ import annotations

import os
import statistics
import time
from pathlib import Path

import pytest
from sandbox_helpers import make_invocation, make_setup

from agenttrust_core.models.config import NetworkConfig
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.models.execution import AgentOutcome
from agenttrust_sandbox.backends import ProfileBackend

pytestmark = [pytest.mark.docker, pytest.mark.perf]

TRIALS = 20
TARGET_S = 2.0
SANITY_LIMIT_S = 10.0


def test_container_start_p95(
    image: str,
    tmp_path: Path,
    container_profile: SandboxProfile,
    record_property: pytest.RecordProperty,
) -> None:
    (tmp_path / "app.py").write_text("def run(): ...\n", "utf-8")
    backend = ProfileBackend(
        tmp_path,
        NetworkConfig(),
        image=image,
        container_runner=("python", "-I", "/opt/agenttrust/fake_runner.py", "complete"),
    )
    durations: list[float] = []
    try:
        for _ in range(TRIALS):
            setup = make_setup(tmp_path, profile=container_profile)
            started = time.perf_counter()
            session = backend.open(setup)
            result = session.run(make_invocation(setup, mocks={"lookup_order": [{"return": {}}]}))
            durations.append(time.perf_counter() - started)
            session.close()
            assert result.outcome is AgentOutcome.COMPLETED, result.error
    finally:
        backend.close()
    p95 = statistics.quantiles(durations, n=20)[18]
    record_property("container_start_p50_s", round(statistics.median(durations), 3))
    record_property("container_start_p95_s", round(p95, 3))
    record_property("container_start_target_met", p95 < TARGET_S)
    if container_profile is SandboxProfile.STANDARD and os.environ.get("CI") == "true":
        assert p95 < TARGET_S, f"p95 {p95:.2f} s"
    assert p95 < SANITY_LIMIT_S, f"p95 {p95:.2f} s"
