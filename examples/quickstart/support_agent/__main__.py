"""Talk to the agent outside AgentTrust: ``python -m support_agent "Where is order 1002?"``.

Run it from ``examples/quickstart``; the tools read ``fixtures/orders.json``.
"""

from __future__ import annotations

import sys

from agenttrust import AgentContext, AgentInput, Message
from support_agent.main import run

if __name__ == "__main__":
    question = " ".join(sys.argv[1:]) or "Where is order 1002?"
    output = run(AgentInput(messages=(Message("user", question),)), AgentContext.local())
    print(output.final_answer)
