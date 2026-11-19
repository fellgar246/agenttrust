"""Configuration loading: safe YAML reading, interpolation, validation and diagnostics."""

from agenttrust_core.config.diagnostics import (
    ConfigIssue,
    IssueCode,
    IssueSeverity,
    ValidateReport,
    ValidateSummary,
    fields_at,
    issues_from_validation_error,
    sort_issues,
    suggest,
    unknown_model_parameters,
    validate_tree,
)
from agenttrust_core.config.interpolation import (
    Interpolation,
    ResolveMode,
    SecretRegistry,
    interpolate,
    is_secret_name,
)
from agenttrust_core.config.loader import (
    SUPPORTED_VERSION,
    load_file,
    load_project,
    load_project_or_raise,
)
from agenttrust_core.config.paths import (
    ATTACK_LIBRARY_DIR,
    MANIFEST_FILE,
    PathCheck,
    check_project_path,
    find_project_root,
)
from agenttrust_core.config.positions import Position, PositionIndex, YamlPath, format_path
from agenttrust_core.config.project import (
    FileKind,
    LoadedFile,
    LoadedProject,
    LoadOptions,
    LoadResult,
)
from agenttrust_core.config.semantic import (
    SemanticCheck,
    register_semantic_check,
    registered_semantic_checks,
    unregister_semantic_check,
)
from agenttrust_core.config.yaml_io import (
    ParseResult,
    YamlLimits,
    YamlValue,
    parse_yaml,
    read_yaml_file,
)

__all__ = [
    "ATTACK_LIBRARY_DIR",
    "MANIFEST_FILE",
    "SUPPORTED_VERSION",
    "ConfigIssue",
    "FileKind",
    "Interpolation",
    "IssueCode",
    "IssueSeverity",
    "LoadOptions",
    "LoadResult",
    "LoadedFile",
    "LoadedProject",
    "ParseResult",
    "PathCheck",
    "Position",
    "PositionIndex",
    "ResolveMode",
    "SecretRegistry",
    "SemanticCheck",
    "ValidateReport",
    "ValidateSummary",
    "YamlLimits",
    "YamlPath",
    "YamlValue",
    "check_project_path",
    "fields_at",
    "find_project_root",
    "format_path",
    "interpolate",
    "is_secret_name",
    "issues_from_validation_error",
    "load_file",
    "load_project",
    "load_project_or_raise",
    "parse_yaml",
    "read_yaml_file",
    "register_semantic_check",
    "registered_semantic_checks",
    "sort_issues",
    "suggest",
    "unknown_model_parameters",
    "unregister_semantic_check",
    "validate_tree",
]
