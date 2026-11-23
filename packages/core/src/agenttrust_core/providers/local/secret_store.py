"""``SecretStore`` over environment variables and a ``.env`` file."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from pydantic import SecretStr

from agenttrust_core.config.dotenv import read_dotenv
from agenttrust_core.errors import SecretNotFoundError
from agenttrust_core.logging import get_logger

__all__ = ["EnvSecretStore"]

_MAX_DOTENV_BYTES = 5_000_000
_log = get_logger("providers.secrets")


class EnvSecretStore:
    """Secrets read from environment variables, then from a ``.env`` file.

    The environment is read on every call, so with the default ``os.environ`` a variable
    exported after the store was created is found. ``dotenv_path`` is read once, when the
    store is created, and never exported to the environment; a missing file is fine.
    Values are returned as ``SecretStr``, and neither errors nor ``repr`` ever show one.
    """

    def __init__(
        self, environ: Mapping[str, str] | None = None, dotenv_path: Path | None = None
    ) -> None:
        self._environ = os.environ if environ is None else environ
        self._dotenv: Mapping[str, str] = {}
        if dotenv_path is not None:
            parsed = read_dotenv(dotenv_path, max_bytes=_MAX_DOTENV_BYTES, file=str(dotenv_path))
            self._dotenv = parsed.values
            for issue in parsed.issues:
                _log.warning("%s:%s: %s", issue.file, issue.line or "-", issue.message)

    def __repr__(self) -> str:
        return "EnvSecretStore()"

    def get(self, name: str) -> SecretStr:
        for source in (self._environ, self._dotenv):  # the environment wins over .env
            if name and name in source:
                return SecretStr(source[name])
        raise SecretNotFoundError(f"secret {name!r} is not set in the environment or .env")

    def has(self, name: str) -> bool:
        return bool(name) and (name in self._environ or name in self._dotenv)
