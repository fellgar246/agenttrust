"""``${…}`` references in ``agenttrust.yaml``: grammar, resolution and secret tracking.

Grammar (no other form is accepted):

- ``${NAME}``: the variable's value
- ``${NAME:-default}``: the value, or ``default`` when the variable is not set
- ``${secret:NAME}``: a value that is always treated as a secret
- ``$${``: a literal ``${``

Only string values of the project manifest are interpolated, never keys or other files.
Resolved values are inserted as they are: a value that contains ``${B}`` is not expanded.

A variable is looked up in the process environment, then in the project's ``.env``,
then in its ``:-`` default. It is a secret when written as ``${secret:NAME}``, when its
name looks sensitive (``is_secret_name``) or when its value looks like a credential
(``looks_like_secret``). A secret used outside ``agent``, ``judges`` and
``integrations`` is an error (``CFG-017``): those are the only sections that may hold one.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final

from pydantic import SecretStr

from agenttrust_core.config.diagnostics import ConfigIssue, IssueCode, IssueSeverity
from agenttrust_core.config.positions import PositionIndex, YamlPath, format_path
from agenttrust_core.config.secret_patterns import find_known_secret, looks_like_secret
from agenttrust_core.models.domain import VariableUse

__all__ = [
    "SECRET_NAME_MARKERS",
    "Interpolation",
    "ResolveMode",
    "SecretRegistry",
    "find_literal_secrets",
    "interpolate",
    "is_secret_name",
]


class ResolveMode(StrEnum):
    STRICT = "strict"
    """An unset variable without default is an error (``CFG-012``)."""
    LENIENT = "lenient"
    """An unset variable is a warning, and type errors in that field become warnings."""
    OFF = "off"
    """No interpolation: ``${…}`` stays as written."""


SECRET_NAME_MARKERS: Final = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE",
    "AUTH",
)


def is_secret_name(name: str) -> bool:
    """Whether a variable name looks sensitive (``OPENAI_API_KEY``, ``DB_PASSWORD``…)."""
    upper = name.upper()
    return any(marker in upper for marker in SECRET_NAME_MARKERS)


class SecretRegistry:
    """Secret values resolved while loading, kept only in memory.

    It feeds exact-value redaction of traces and logs. ``repr`` shows names only.
    """

    __slots__ = ("_values",)

    def __init__(self) -> None:
        self._values: dict[str, SecretStr] = {}

    def add(self, name: str, value: SecretStr) -> None:
        if value.get_secret_value():
            self._values[name] = value

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._values))

    def values(self) -> Iterator[str]:
        for value in self._values.values():
            yield value.get_secret_value()

    def __contains__(self, value: object) -> bool:
        return isinstance(value, str) and any(value == known for known in self.values())

    def __len__(self) -> int:
        return len(self._values)

    def __repr__(self) -> str:
        return f"SecretRegistry(names={list(self.names())})"


@dataclass(frozen=True, slots=True)
class Interpolation:
    tree: Any
    """The manifest tree with references resolved (a new tree; the input is not changed)."""
    variables: tuple[VariableUse, ...] = ()
    secrets: SecretRegistry = field(default_factory=SecretRegistry)
    sources: Mapping[YamlPath, str] = field(default_factory=dict)
    """Path → value as written (``${OPENAI_API_KEY}``) for every interpolated value."""
    unresolved: frozenset[YamlPath] = frozenset()
    """Paths whose value still contains an unset variable (``lenient`` mode)."""
    issues: tuple[ConfigIssue, ...] = ()


_TOKEN: Final = re.compile(r"\$\$\{|\$\{")
_NAME: Final = r"[A-Za-z_][A-Za-z0-9_]*"
_BODY: Final = re.compile(
    rf"^(?:secret:(?P<secret>{_NAME})|(?P<name>{_NAME})(?::-(?P<default>.*))?)$"
)
_SYNTAX_HELP: Final = (
    "use ${NAME}, ${NAME:-default} or ${secret:NAME}; write $${ for a literal '${'"
)
# agent: replaced by references before storage; judges and integrations: never written to a run.
SECTIONS_THAT_ACCEPT_SECRETS: Final = ("agent.", "judges.", "integrations.")
_PLAIN_FIELD_HINT: Final = (
    "secrets are accepted only under agent, judges and integrations; "
    "use a plain variable or a literal here"
)


@dataclass(frozen=True, slots=True)
class _Reference:
    name: str
    default: str | None
    explicit_secret: bool

    @property
    def secret(self) -> bool:
        return self.explicit_secret or is_secret_name(self.name)


class _SyntaxError(Exception):
    pass


def _segments(text: str) -> list[str | _Reference]:
    """Split a string into literal text and references. Raises ``_SyntaxError``."""
    parts: list[str | _Reference] = []
    position = 0
    # A reference body never contains a token (that is a syntax error), so matches found
    # after a reference always start past it.
    for match in _TOKEN.finditer(text):
        parts.append(text[position : match.start()])
        if match.group() == "$${":
            parts.append("${")
            position = match.end()
            continue
        close = text.find("}", match.end())
        if close == -1:
            raise _SyntaxError("'${' is not closed with '}'")
        body = _BODY.match(text[match.end() : close])
        if body is None:
            raise _SyntaxError("invalid variable reference")
        default = body.group("default")
        if default is not None and "${" in default:
            raise _SyntaxError("a default value cannot contain another reference")
        parts.append(
            _Reference(
                name=body.group("secret") or body.group("name"),
                default=default,
                explicit_secret=body.group("secret") is not None,
            )
        )
        position = close + 1
    parts.append(text[position:])
    return [part for part in parts if part != ""]


class _Resolver:
    def __init__(
        self,
        *,
        file: str,
        positions: PositionIndex,
        environ: Mapping[str, str],
        dotenv: Mapping[str, str],
        mode: ResolveMode,
    ) -> None:
        self.file = file
        self.positions = positions
        self.environ = environ
        self.dotenv = dotenv
        self.mode = mode
        self.variables: list[VariableUse] = []
        self.secrets = SecretRegistry()
        self.sources: dict[YamlPath, str] = {}
        self.unresolved: set[YamlPath] = set()
        self.issues: list[ConfigIssue] = []

    def issue(
        self,
        code: IssueCode,
        severity: IssueSeverity,
        message: str,
        path: YamlPath,
        suggestion: str,
    ) -> None:
        at = self.positions.locate(path)
        self.issues.append(
            ConfigIssue(
                code=code,
                severity=severity,
                file=self.file,
                line=at.line if at else None,
                column=at.column if at else None,
                path=format_path(path),
                message=message,
                suggestion=suggestion,
            )
        )

    def walk(self, node: Any, path: YamlPath) -> Any:
        if isinstance(node, dict):
            return {key: self.walk(value, (*path, key)) for key, value in node.items()}
        if isinstance(node, list):
            return [self.walk(item, (*path, index)) for index, item in enumerate(node)]
        if isinstance(node, str) and "${" in node:
            return self.string(node, path)
        return node

    def string(self, text: str, path: YamlPath) -> str:
        try:
            parts = _segments(text)
        except _SyntaxError as error:
            self.issue(IssueCode.INTERPOLATION_SYNTAX, "error", str(error), path, _SYNTAX_HELP)
            return text
        references = [part for part in parts if isinstance(part, _Reference)]
        if references:
            self.sources[path] = text
        return "".join(
            part if isinstance(part, str) else self.resolve(part, path) for part in parts
        )

    def resolve(self, reference: _Reference, path: YamlPath) -> str:
        value = self.environ.get(reference.name)
        source = "env"
        if value is None and reference.name in self.dotenv:
            value, source = self.dotenv[reference.name], "dotenv"
        if value is None and reference.default is not None:
            value, source = reference.default, "default"
        if value is None:
            self.unresolved.add(path)
            strict = self.mode is ResolveMode.STRICT
            self.issue(
                IssueCode.UNDEFINED_VARIABLE,
                "error" if strict else "warning",
                f"variable '{reference.name}' is not set",
                path,
                f"set {reference.name} in the environment or in .env, or give it a default: "
                f"${{{reference.name}:-value}}",
            )
            self.record(reference, "unresolved", None, path)
            return f"${{{reference.name}}}"
        secret = reference.secret or looks_like_secret(value)
        if secret:
            self.secrets.add(reference.name, SecretStr(value))
        self.record(reference, source, None if secret else value, path, secret=secret)
        return value

    def record(
        self,
        reference: _Reference,
        source: str,
        value: str | None,
        path: YamlPath,
        *,
        secret: bool | None = None,
    ) -> None:
        self.variables.append(
            VariableUse(
                name=reference.name,
                secret=reference.secret if secret is None else secret,
                source=source,  # type: ignore[arg-type]
                value=value,
                file=self.file,
                path=format_path(path),
            )
        )

    def refuse_secrets_in_plain_fields(self) -> None:
        """CFG-017 for every secret used outside the sections that may hold one."""
        located = {format_path(path): path for path in self.sources}
        for use in self.variables:
            if not use.secret or use.path.startswith(SECTIONS_THAT_ACCEPT_SECRETS):
                continue
            self.issue(
                IssueCode.SECRET_IN_PLAIN_FIELD,
                "error",
                f"variable '{use.name}' is a secret and cannot be used in '{use.path}'",
                located[use.path],
                _PLAIN_FIELD_HINT,
            )


def interpolate(
    tree: Any,
    *,
    file: str,
    positions: PositionIndex,
    environ: Mapping[str, str],
    dotenv: Mapping[str, str] | None = None,
    mode: ResolveMode = ResolveMode.STRICT,
) -> Interpolation:
    """Resolve the references in a manifest tree. Keys are never interpolated.

    ``environ`` wins over ``dotenv`` (the parsed ``.env``), which wins over defaults.
    """
    if mode is ResolveMode.OFF:
        return Interpolation(tree)
    resolver = _Resolver(
        file=file, positions=positions, environ=environ, dotenv=dotenv or {}, mode=mode
    )
    resolved = resolver.walk(tree, ())
    resolver.refuse_secrets_in_plain_fields()
    return Interpolation(
        tree=resolved,
        variables=tuple(resolver.variables),
        secrets=resolver.secrets,
        sources=resolver.sources,
        unresolved=frozenset(resolver.unresolved),
        issues=tuple(resolver.issues),
    )


def _literal_text(text: str) -> str:
    """``text`` without its ``${…}`` references (each one becomes a space)."""
    try:
        parts = _segments(text) if "${" in text else [text]
    except _SyntaxError:
        return text  # reported by interpolation; scan the text as written
    return " ".join(part for part in parts if isinstance(part, str))


def find_literal_secrets(
    tree: Any, *, file: str, positions: PositionIndex, secrets: SecretRegistry | None = None
) -> tuple[ConfigIssue, ...]:
    """``CFG-W04`` warnings for credentials written literally in a manifest tree.

    Only text outside ``${…}`` references counts. Each credential found is added to
    ``secrets`` so it is redacted like any other secret.
    """
    issues: list[ConfigIssue] = []

    def walk(node: Any, path: YamlPath) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, (*path, key))
        elif isinstance(node, list):
            for index, item in enumerate(node):
                walk(item, (*path, index))
        elif isinstance(node, str) and (found := find_known_secret(_literal_text(node))):
            shown = format_path(path)
            if secrets is not None:
                secrets.add(f"literal:{shown}", SecretStr(found.text))
            at = positions.locate(path)
            issues.append(
                ConfigIssue(
                    code=IssueCode.LITERAL_SECRET,
                    severity="warning",
                    file=file,
                    line=at.line if at else None,
                    column=at.column if at else None,
                    path=shown,
                    message=f"value looks like a real {found.kind}",
                    suggestion="move it to .env or the environment and reference it as ${NAME}",
                )
            )

    walk(tree, ())
    return tuple(issues)
