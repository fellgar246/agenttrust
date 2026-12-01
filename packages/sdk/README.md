# agenttrust

The AgentTrust SDK: the part of AgentTrust that an agent imports.

## The agent contract

An agent is a callable `run(inp, ctx)`, a function or a coroutine, that receives the
conversation (`AgentInput`) and the trial context (`AgentContext`) and returns an
`AgentOutput`, a string (its final answer) or `None`:

```python
from agenttrust import AgentContext, AgentInput, AgentOutput, agent, step, tool


@tool
def lookup_order(order_id: str) -> dict:
    """Find an order by its id."""
    return {"id": order_id, "status": "shipped"}  # your real implementation


@step(type="plan")
def read_order_id(text: str) -> str:
    return text.split()[-1].rstrip("?")


@agent(name="support-agent")
def run(inp: AgentInput, ctx: AgentContext) -> AgentOutput:
    order = lookup_order(order_id=read_order_id(inp.last_user_message or ""))
    return AgentOutput(final_answer=f"Order {order['id']} is {order['status']}.")
```

Point `agent.entrypoint` in `agenttrust.yaml` at it (`my_agent.main:run`) and declare
each tool under `agent.tools`. `examples/quickstart/support_agent` is a complete example.

## Outside AgentTrust nothing changes

The decorators are transparent: the function returns and raises exactly as it would
undecorated, and a tool runs its real body. `AgentContext.local()` gives the agent a
context for your own tests; `ctx.tools.call("lookup_order", {"order_id": "1"})` runs the
decorated tool by name.

## During a trial

- `@tool` never runs the body. The call goes to the tool router, which answers from the
  test case's mocks, refuses tools that `agenttrust.yaml` does not declare, and asks the
  trial's policies before and after the call. A failed or refused call reaches the agent
  as a `ToolError`, a call a policy stopped as a `ToolBlockedError` (with `policy_id`);
  catch them to tell the model, or let them end the trial.
- `@step` records a step of the trajectory; each tool call is recorded with its
  arguments and answer.
- `AgentContext` carries the trial's identifiers, its seed (`ctx.random` is a random
  generator seeded with it, so an agent that needs randomness stays reproducible), the
  working directory and the paths of the case's fixtures.
- Threads do not inherit the trial: wrap what a thread runs with
  `agenttrust.propagate(function)`. A tool called from a thread without it fails instead
  of running its real body.

## The model

`ctx.model.complete(messages, tools=ctx.tools.specs())` asks the agent's model
(`agent.model`) for a completion; `acomplete` is the asynchronous form. During a trial the
call goes through the runner to AgentTrust, which answers from the provider or from a
recorded cassette, so the agent never holds a provider key. The reply has `text`,
`tool_calls`, `usage` and `as_message()`, the assistant message for the next turn. A call
the platform cannot answer raises `ModelError`. Outside AgentTrust, pass a model to
`AgentContext.local(model=...)`: a function from `ModelRequest` to `ModelResponse`.

## LangGraph

With `agenttrust[langgraph]`, a LangGraph graph runs as the agent: set
`adapter: langgraph` and point `agent.entrypoint` at the compiled graph (or a function that
returns it). Build it with two wrappers:

```python
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import ToolNode

from agenttrust.adapters.langgraph import chat_model, route_tools

tools = route_tools([lookup_order])  # LangChain tools or plain functions
model = chat_model(ChatOpenAI(model="gpt-5-mini-2025-08-07")).bind_tools(tools)
tool_node = ToolNode(tools)
```

During a trial `model` asks `ctx.model` and each tool call goes through the tool router;
outside, `ChatOpenAI` answers and the tools run. The case's messages go in as
`{"messages": [...]}`, each node of the graph is a step of the trajectory, and the last AI
message is the final answer.

## The runner

`python -m agenttrust.runner` is the process the sandbox starts for each trial. It reads
the trial on standard input, loads the entry point from the read-only copy of the
project, runs the agent and reports spans and the result on standard output. What the
agent prints goes to the trial's `agent.log`.

License: Apache-2.0.
