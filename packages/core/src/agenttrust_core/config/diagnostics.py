"""Configuration issues: the compiler-style diagnostics reported for project files."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from agenttrust_core.models.base import ATModel

__all__ = ["ConfigIssue", "IssueCode", "IssueSeverity"]

IssueSeverity = Literal["error", "warning", "info"]


class IssueCode(StrEnum):
    """Stable diagnostic codes for configuration problems."""

    YAML_SYNTAX = "CFG-001"
    DUPLICATE_KEY = "CFG-002"
    UNKNOWN_FIELD = "CFG-003"
    MISSING_FIELD = "CFG-004"
    INVALID_VALUE = "CFG-005"
    UNSUPPORTED_VERSION = "CFG-006"
    FILE_NOT_FOUND = "CFG-007"
    PATH_OUTSIDE_ROOT = "CFG-008"
    DUPLICATE_ID = "CFG-009"
    UNKNOWN_REFERENCE = "CFG-010"
    INTERPOLATION_SYNTAX = "CFG-011"
    UNDEFINED_VARIABLE = "CFG-012"
    LIMIT_EXCEEDED = "CFG-013"
    FORBIDDEN_YAML = "CFG-014"
    UNKNOWN_MODEL_PARAMETER = "CFG-W01"
    PLUGIN_NOT_INSTALLED = "CFG-W02"
    UNKNOWN_ADAPTER = "CFG-W03"
    LITERAL_SECRET = "CFG-W04"  # noqa: S105 - a diagnostic code, not a secret


class ConfigIssue(ATModel):
    """One problem in a project file, located like a compiler error."""

    code: Annotated[str, StringConstraints(pattern=r"^[A-Z]+-[A-Z0-9]+$")]
    """Stable code such as ``CFG-003``; see ``IssueCode`` for the core catalog."""
    severity: IssueSeverity
    file: str
    """Path of the file, relative to the project root."""
    line: Annotated[int, Field(ge=1)] | None = None
    """1-based line, when the problem has a location."""
    column: Annotated[int, Field(ge=1)] | None = None
    """1-based column, when the problem has a location."""
    path: str = ""
    """Field path such as ``cases[0].expectations[1].tool``; empty for the whole file."""
    message: str
    """What is wrong. Never contains secret values."""
    suggestion: str | None = None
    """How to fix it, for example the closest valid field name."""
