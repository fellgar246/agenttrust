# ADR-023 — LangChain and LangGraph as the first agent framework
- Status: Accepted
- Date: 2026-11-30

## Context
AgentTrust tests agents built by other people, and most agents are built with a framework rather than by hand. A framework adapter has to do three things the generic SDK contract already does for hand-written agents: route every tool call through the tool router (the host serves mocks, guards and injections, and writes `tool.call` spans), route every model call through the platform's model gateway (live, recorded or replayed, with the provider key outside the sandbox), and show the agent's steps in the trace. Supporting one framework well comes before supporting several.

## Decision
- **LangGraph first**, including LangChain agents built on LangGraph. The adapter is the `agenttrust[langgraph]` extra, which pins `langgraph>=1.0,<2` and `langchain-core>=1.0,<2` (tested with LangGraph 1.2 and LangChain Core 1.8). The agent runner image installs it.
- **Explicit wrappers, no patching.** `chat_model(fallback)` is a LangChain chat model that, inside a trial, asks `ctx.model` and, outside, delegates to `fallback` (for example `ChatOpenAI(...)`). `route_tools(tools)` wraps LangChain tools so that, inside a trial, each call goes through the tool router and a refused or failed call reaches the model as a tool error; outside, the tool runs as written. The author changes two lines and the graph keeps its shape.
- **Callbacks only for the trace.** The runner passes a LangChain callback that opens an `agent.step` span for each graph node. Model and tool spans come from the wrappers, so nothing is recorded twice.
- **The graph runs inside the sandbox**, loaded from `agent.entrypoint` with `adapter: langgraph`: a compiled graph, or a function that returns one. The case's messages go in as `{"messages": [...]}`; the content of the last AI message is the final answer. A graph with another state schema uses the `python` adapter and calls the graph itself.

## Alternatives considered
- **Callbacks for everything**: they observe calls but cannot answer them, so mocks, replay and guards would be impossible.
- **Patching `ChatOpenAI` and tool classes**: no change for the author, but it depends on private internals, breaks between releases and hides what AgentTrust does.
- **Evaluating the agent over HTTP as a black box**: works for any framework, but tool and model calls would happen outside AgentTrust's control; it is kept for later as a separate adapter.
- **Another framework first** (OpenAI Agents SDK, Claude Agent SDK, CrewAI): smaller adoption among the agents this project targets.

## Consequences
- (+) Mocked tools, recorded model calls and guards work for LangGraph agents exactly as for hand-written ones.
- (+) The same graph runs in production (with the fallback model and the real tools) and under AgentTrust.
- (−) The runner image grows to about 300 MB with LangChain and its dependencies.
- (−) `tool_choice` is not forwarded to the model inside a trial; the gateway's request has no field for it yet.
- (risk) LangChain releases often; the extra keeps the major version and the CI runs the adapter's tests on every change.

## Related
- [ADR-001](ADR-001-monorepo-uv.md) — the extra lives in the SDK package of the workspace.
- [ADR-024](ADR-024-example-model-snapshot.md) — the model of `examples/langgraph-support/`, the adapter's example project.
