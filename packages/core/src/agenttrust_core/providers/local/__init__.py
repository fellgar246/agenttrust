"""Local implementations of the infrastructure interfaces: no network, no cloud SDK."""

from agenttrust_core.providers.local.object_store import LocalFSObjectStore

__all__ = ["LocalFSObjectStore"]
