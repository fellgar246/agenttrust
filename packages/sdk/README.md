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

## Guard mode

`agenttrust.Guard` applies the project's policies to your own application, with no
harness and no sandbox: the same files, the same engine, the same decisions.

```python
from agenttrust import ApprovalRequest, Guard

def ask_a_person(request: ApprovalRequest) -> bool:
    return review_queue.approve(request.policy_id, request.tool, dict(request.args))

guard = Guard.from_project("path/to/project", approve=ask_a_person)
log.info("policies", extra={"versions": dict(guard.versions)})

session = guard.session(user={"id": "u-42", "role": "agent"})  # one per conversation

args = {"order_id": "1001", "amount": 40}
decision = session.check("issue_refund", args)
if not decision.allowed:
    tell_the_model(decision.reason)
else:
    result = issue_refund(**args)
    delivered = session.record("issue_refund", args, result=result)
    if delivered.allowed:
        tell_the_model(delivered.replacement)  # rewritten when a policy redacted it

answer = session.check_output(text=reply)
show(answer.replacement["text"] if answer.allowed else "I can't share that.")
```

- `Guard.from_project` loads the project with the checks of `agenttrust validate` and
  raises `ConfigValidationError` (with the same issue codes) when it is invalid, so a
  broken policy fails at startup, never during a call. An unset `${VARIABLE}` without a
  default is an error; pass `environ=` to supply variables explicitly.
- `session.check` evaluates `tool_call` policies, `session.record` evaluates
  `tool_result` policies and returns the value to deliver, and `session.check_output`
  evaluates `final_output` policies. Policies see the session's own history, its `user`,
  and `counters`; call `session.record_model_call(tokens=..., cost_usd=...)` after each
  model call to keep `counters.model_calls`, `tokens` and `cost_usd` current.
- `Decision.action` is `allow`, `approve`, `redact`, `block` or `deny`; `allowed` is true
  for the first three. `policy_id` and `reason` say which policy decided and why.
- Every decision fails closed: a tool missing from `agent.tools` is blocked, a policy
  that asks for approval is denied unless `approve` returns `True` (a missing callback,
  or one that raises, is a no), and an error inside the guard blocks.
- The guard writes no spans. `Decision.checks` holds the attributes of each
  `policy.check` the harness would record (see `docs/reference/spans.md`), for your own
  observability. One guard serves the whole application; a session is safe to share
  between threads.

## The runner

`python -m agenttrust.runner` is the process the sandbox starts for each trial. It reads
the trial on standard input, loads the entry point from the read-only copy of the
project, runs the agent and reports spans and the result on standard output. What the
agent prints goes to the trial's `agent.log`.

License: Apache-2.0.
