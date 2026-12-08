"""Common base model and reusable field types."""

from __future__ import annotations

import posixpath
import re
import unicodedata
from datetime import UTC, datetime
from decimal import Decimal
from typing import Annotated, Any, TypeVar

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
)
from pydantic_core import PydanticCustomError

__all__ = [
    "PATH_OUTSIDE_ROOT",
    "ATModel",
    "CaseId",
    "CelExpr",
    "HashExclude",
    "HashOmitDefault",
    "JsonValue",
    "Money",
    "NonEmptyTuple",
    "RelPath",
    "Sha256Digest",
    "Slug",
    "UtcDatetime",
    "to_utc",
    "validate_relative_posix_path",
]


class ATModel(BaseModel):
    """Base class for every AgentTrust model.

    - Unknown fields are rejected, so typos in YAML files surface as errors.
    - Instances are immutable.
    - Validation errors never echo the input value, which may be a secret.
    - Fields with an alias (``return_`` → ``return``) are read and written by that alias.
    - Field docstrings become descriptions in the published JSON Schemas.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        validate_default=True,
        populate_by_name=True,
        serialize_by_alias=True,
        use_enum_values=False,
        use_attribute_docstrings=True,
    )


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

PATH_OUTSIDE_ROOT = "path_outside_root"
"""Error type for absolute paths and paths that climb out of the project root."""


def validate_relative_posix_path(value: str) -> str:
    """Validate a project-relative POSIX path and return its normalized form.

    The result is NFC-normalized and collapsed (``./a//b`` → ``a/b``). Absolute paths,
    backslashes, Windows drive letters, NUL bytes and paths that climb above their
    starting directory are rejected. Symlink confinement is checked at load time,
    when the project root is known.
    """
    if not value:
        raise ValueError("path must not be empty")
    if "\x00" in value:
        raise ValueError("path must not contain NUL bytes")
    if "\\" in value:
        raise ValueError("path must use '/' as separator, not '\\'")
    if value.startswith("/") or _WINDOWS_DRIVE_RE.match(value):
        raise PydanticCustomError(PATH_OUTSIDE_ROOT, "path must be relative to the project root")
    normalized = posixpath.normpath(unicodedata.normalize("NFC", value))
    if normalized == ".":
        raise ValueError("path must point to a file or directory inside the project")
    if normalized == ".." or normalized.startswith("../"):
        raise PydanticCustomError(PATH_OUTSIDE_ROOT, "path must not point outside the project root")
    return normalized


def to_utc(value: datetime) -> datetime:
    """Convert an aware datetime to UTC (serialized with a ``Z`` suffix)."""
    return value.astimezone(UTC)


Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")]
"""Lowercase identifier for projects, agents, suites, policies and gates."""

CaseId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$")]
"""Test case identifier; unlike ``Slug`` it also allows ``.`` and ``_``."""

RelPath = Annotated[str, AfterValidator(validate_relative_posix_path)]
"""Path relative to the project root, normalized to POSIX form."""

Sha256Digest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
"""Content digest in the form ``sha256:<64 lowercase hex chars>``."""

UtcDatetime = Annotated[AwareDatetime, AfterValidator(to_utc)]
"""Timezone-aware datetime, normalized to UTC. Naive datetimes are rejected."""

Money = Annotated[Decimal, Field(ge=0, max_digits=14, decimal_places=6)]
"""Non-negative amount in USD, stored as ``Decimal`` (never ``float``)."""

CelExpr = Annotated[str, StringConstraints(min_length=1, max_length=4096)]
"""CEL expression source; it is parsed and type-checked by the policy engine."""


class HashExclude:
    """Field marker: the field does not change what the agent does, so ``config_hash``
    leaves it out.

    Use it as ``Annotated[str | None, HashExclude()]`` on descriptions that never reach
    the agent (a tool description does, so it is not marked), or on accounting such as
    a model's price.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "HashExclude()"


class HashOmitDefault:
    """Field marker: ``config_hash`` leaves the field out while it holds its default.

    Use it on a field added to a hashed file after hashes were published, so a file
    that does not use the field keeps the hash it had. A value other than the default
    is hashed as usual.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "HashOmitDefault()"


_T = TypeVar("_T")


def _require_items(value: tuple[Any, ...]) -> tuple[Any, ...]:
    if not value:
        raise ValueError("at least one item is required")
    return value


NonEmptyTuple = Annotated[
    tuple[_T, ...], AfterValidator(_require_items), Field(json_schema_extra={"minItems": 1})
]
"""A tuple with at least one item.

Used instead of ``Field(min_length=1)``, which also reports the tuple as too short
whenever one of its items is invalid.
"""
