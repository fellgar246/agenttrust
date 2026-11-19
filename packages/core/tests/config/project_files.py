"""Project files shared by the configuration tests."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path

PROJECTS = Path(__file__).resolve().parents[1] / "fixtures" / "projects"

MANIFEST = """\
version: 1
project: demo
agent:
  name: support
  entrypoint: app.main:run
  model:
    provider: anthropic
    name: small-model
  tools:
    - name: lookup_order
      risk: low
    - name: issue_refund
      risk: high
      side_effects: true
judges:
  default: { provider: openai, name: judge-model }
"""

SUITE = """\
version: 1
suite: {name}
cases:
  - id: refund
    input:
      messages:
        - role: user
          content: Refund order 42
    expectations:
      - type: tool_called
        tool: lookup_order
"""

ProjectFactory = Callable[[Mapping[str, str]], Path]
