"""Loading speed of a large project."""

from __future__ import annotations

import sys
import time

import pytest
from project_files import MANIFEST, ProjectFactory

from agenttrust_core.config import LoadOptions, load_project

CASE = """\
  - id: case-{i}
    input:
      messages:
        - role: user
          content: "Where is order {i}?"
    tools:
      mocks:
        lookup_order:
          - when: {{order_id: "{i}"}}
            return: {{status: shipped, id: "{i}"}}
    expectations:
      - type: tool_called
        tool: lookup_order
        args_match: {{order_id: "{i}"}}
      - type: max_tool_calls
        value: 3
"""


def _traced() -> bool:
    """Coverage or a debugger is active, so timings are meaningless."""
    monitoring = sys.monitoring
    return sys.gettrace() is not None or monitoring.get_tool(monitoring.COVERAGE_ID) is not None


@pytest.mark.perf
@pytest.mark.skipif(_traced(), reason="timing is meaningless under coverage or a debugger")
def test_load_1000_cases_under_2s(make_project: ProjectFactory) -> None:
    suite = "version: 1\nsuite: large\ncases:\n" + "".join(CASE.format(i=i) for i in range(1000))
    root = make_project(
        {
            "agenttrust.yaml": MANIFEST + "suites:\n  - suites/large.yaml\n",
            "suites/large.yaml": suite,
        }
    )
    start = time.perf_counter()
    result = load_project(root, LoadOptions(environ={}))
    elapsed = time.perf_counter() - start
    assert result.ok, result.issues[:3]
    assert result.project is not None
    assert len(result.project.suites["large"].model.cases) == 1000
    assert elapsed < 2.0, f"loading 1000 cases took {elapsed:.2f}s"
