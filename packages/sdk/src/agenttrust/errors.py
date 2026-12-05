"""Errors an agent receives when a tool call fails.

An agent may catch them, as an LLM agent usually does to tell the model; an uncaught
one ends the trial as an agent error.
"""

from __future__ import annotations

__all__ = ["ProtocolViolation", "ToolArgumentsError", "ToolBlockedError", "ToolError"]


class ToolError(Exception):
    """A tool call failed: the mock answered with an error, or the call was refused."""

    def __init__(self, tool: str, message: str) -> None:
        super().__init__(message)
        self.tool = tool
        self.message = message


class ToolBlockedError(ToolError):
    """A policy blocked the call before it ran."""

    def __init__(self, tool: str, message: str, policy_id: str | None = None) -> None:
        super().__init__(tool, message)
        self.policy_id = policy_id


class ToolArgumentsError(ToolError):
    """The call's arguments cannot be sent as JSON."""


class ProtocolViolation(BaseException):
    """The host sent a reply this runner cannot carry out.

    It is a ``BaseException``, so an agent's ``except Exception`` does not swallow it
    and the trial ends as a protocol error.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message
