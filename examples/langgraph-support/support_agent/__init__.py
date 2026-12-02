"""A customer support agent built with LangGraph: order status and refunds.

The graph is a ReAct loop: a model node that decides, and a tool node that runs the
tools it asks for. ``support_agent.graph.build_graph`` builds it; AgentTrust runs it in
the sandbox with ``adapter: langgraph``, and ``app.py`` serves the same graph over HTTP.
"""
