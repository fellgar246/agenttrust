# agenttrust

The AgentTrust SDK: the part of AgentTrust that an agent imports.

An agent is a callable `run(inp, ctx)`, a function or a coroutine, that receives the
conversation (`AgentInput`) and the trial context (`AgentContext`) and returns an
`AgentOutput`, a string (its final answer) or `None`:

```python
from agenttrust import AgentContext, AgentInput, AgentOutput


def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    question = inp.last_user_message or ""
    return AgentOutput(final_answer=f"You asked: {question}")
```

Point `agent.entrypoint` in `agenttrust.yaml` at it (`my_agent.main:run`). Outside
AgentTrust the same function runs as it is; `AgentContext.local()` gives it a context
for your own tests.

`AgentContext` carries the trial's identifiers, its seed (`ctx.random` is a random
generator seeded with it, so an agent that needs randomness stays reproducible), the
working directory and the paths of the case's fixtures.

License: Apache-2.0.
