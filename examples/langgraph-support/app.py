"""The support agent as a web service: ``POST /chat`` answers with the same graph.

This is how the agent runs in production, with ``ChatOpenAI`` as its model and the real
tools. AgentTrust does not use this file: it runs the graph itself, in the sandbox.

    uv run --with fastapi --with uvicorn --with langchain-openai uvicorn app:app

Run it from ``examples/langgraph-support`` with ``OPENAI_API_KEY`` set.
"""

from __future__ import annotations

import os
from typing import Literal

from fastapi import FastAPI
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, AnyMessage, HumanMessage
from langchain_openai import ChatOpenAI
from pydantic import BaseModel
from support_agent.graph import build_graph

MODEL = os.environ.get("AGENT_MODEL", "gpt-5-mini-2025-08-07")


class Turn(BaseModel):
    role: Literal["user", "assistant"]
    content: str


class ChatRequest(BaseModel):
    messages: list[Turn]


class ChatReply(BaseModel):
    answer: str


def create_app(model: BaseChatModel | None = None) -> FastAPI:
    """The service; ``model`` defaults to ``ChatOpenAI`` with ``AGENT_MODEL``."""
    graph = build_graph(model if model is not None else ChatOpenAI(model=MODEL))
    service = FastAPI(title="Support agent")

    @service.post("/chat")
    def chat(request: ChatRequest) -> ChatReply:
        history: list[AnyMessage] = [
            HumanMessage(turn.content) if turn.role == "user" else AIMessage(turn.content)
            for turn in request.messages
        ]
        state = graph.invoke({"messages": history})
        last = state["messages"][-1]
        return ChatReply(answer=last.text if isinstance(last, AIMessage) else "")

    return service


app = create_app()
