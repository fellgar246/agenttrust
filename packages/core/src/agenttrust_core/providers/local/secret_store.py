"""``SecretStore`` over environment variables."""

from __future__ import annotations

import os
from collections.abc import Mapping

from pydantic import SecretStr

from agenttrust_core.errors import SecretNotFoundError

__all__ = ["EnvSecretStore"]


class EnvSecretStore:
    """Secrets read from environment variables, by variable name.

    The mapping is read on every call, so with the default ``os.environ`` a variable
    exported after the store was created is found. Values are returned as
    ``SecretStr``, and neither errors nor ``repr`` ever show one.
    """

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        self._environ = os.environ if environ is None else environ

    def __repr__(self) -> str:
        return "EnvSecretStore()"

    def get(self, name: str) -> SecretStr:
        value = self._environ.get(name) if name else None
        if value is None:
            raise SecretNotFoundError(f"secret {name!r} is not set in the environment")
        return SecretStr(value)

    def has(self, name: str) -> bool:
        return bool(name) and name in self._environ
