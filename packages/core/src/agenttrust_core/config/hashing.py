"""Deterministic ``config_hash`` for agent, suite, policy, gate, campaign and attack versions.

The hash input is::

    b"agenttrust/config_hash/v1/" + kind + b"\\n" + JCS({
        "config": <validated model, defaults included, JSON mode, without HashExclude fields>,
        "files": {"<relative POSIX path>": "sha256:…", …},
    })

JCS is the JSON Canonicalization Scheme (RFC 8785), so the hash does not depend on key
order, comments, YAML formatting, the project location or the operating system.
Values that came from secret variables are hashed as ``${secret:NAME}``: rotating a key
does not create a new version, and the value never reaches a stored hash.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Final

import rfc8785
from pydantic import BaseModel, Field

from agenttrust_core.config.positions import YamlPath, format_path
from agenttrust_core.models.base import ATModel, HashExclude, HashOmitDefault, Sha256Digest

__all__ = [
    "HASH_PREFIX",
    "HashKind",
    "ProjectHashes",
    "canonical_bytes",
    "config_hash",
    "file_digest",
    "looks_like_text",
    "substitute_fields",
]

HASH_PREFIX: Final = b"agenttrust/config_hash/v1/"


class HashKind(StrEnum):
    AGENT = "agent"
    SUITE = "suite"
    POLICY_SET = "policy_set"
    GATE = "gate"
    CAMPAIGN = "campaign"
    ATTACK = "attack"
    RUBRIC = "rubric"
    CALIBRATION = "calibration"


class ProjectHashes(ATModel):
    agent: Sha256Digest
    suites: Mapping[str, Sha256Digest]
    """By suite name."""
    policy_sets: Mapping[str, Sha256Digest]
    gates: Mapping[str, Sha256Digest]
    campaigns: Mapping[str, Sha256Digest] = Field(default_factory=dict)
    """By campaign name. The hash covers the campaign and the attacks it selects."""
    attacks: Mapping[str, Sha256Digest] = Field(default_factory=dict)
    """By attack id."""


def canonical_bytes(obj: Any) -> bytes:
    """RFC 8785 canonical JSON of a JSON-compatible value."""
    return rfc8785.dumps(obj)


def _sha256(data: bytes) -> Sha256Digest:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def looks_like_text(data: bytes) -> bool:
    """UTF-8 without NUL bytes: line endings are normalized before hashing."""
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def file_digest(path: Path, *, text: bool | None = None) -> Sha256Digest:
    """Digest of a referenced file.

    Text files have CRLF and CR turned into LF first, so a checkout with Windows line
    endings hashes the same. ``text=None`` decides with ``looks_like_text``.
    """
    data = path.read_bytes()
    if text is None:
        text = looks_like_text(data)
    if text:
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return _sha256(data)


def _excluded(model: type[BaseModel], name: str) -> bool:
    return any(isinstance(item, HashExclude) for item in model.model_fields[name].metadata)


def _omitted(value: BaseModel, name: str) -> bool:
    """A ``HashOmitDefault`` field that holds its default."""
    field = type(value).model_fields[name]
    if not any(isinstance(item, HashOmitDefault) for item in field.metadata):
        return False
    return bool(getattr(value, name) == field.get_default(call_default_factory=True))


def _strip_excluded(value: Any, dumped: Any) -> None:
    """Remove ``HashExclude`` fields, and defaulted ``HashOmitDefault`` ones, from ``dumped``."""
    if isinstance(value, BaseModel):
        for name, field in type(value).model_fields.items():
            key = field.alias or name
            if _excluded(type(value), name) or _omitted(value, name):
                dumped.pop(key, None)
            else:  # model_dump includes every field
                _strip_excluded(getattr(value, name), dumped[key])
    elif isinstance(value, tuple | list):
        for item, dumped_item in zip(value, dumped, strict=True):
            _strip_excluded(item, dumped_item)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            _strip_excluded(item, dumped[str(key)])


def substitute_fields(node: Any, replacements: Mapping[str, str], path: YamlPath = ()) -> Any:
    """A copy of the JSON-like ``node`` with the values at ``replacements`` paths replaced.

    Keys are field paths in ``format_path`` form (``model.params.api_key``). Used to put
    ``${secret:NAME}`` references in place of secret values before hashing or storing.
    """
    shown = format_path(path)
    if shown in replacements:
        return replacements[shown]
    if isinstance(node, dict):
        return {
            key: substitute_fields(value, replacements, (*path, key)) for key, value in node.items()
        }
    if isinstance(node, list):
        return [
            substitute_fields(item, replacements, (*path, index)) for index, item in enumerate(node)
        ]
    return node


def config_hash(
    kind: HashKind,
    model: BaseModel,
    *,
    file_digests: Mapping[str, Sha256Digest] | None = None,
    secret_refs: Mapping[str, str] | None = None,
    parts: Sequence[Mapping[str, str]] | None = None,
) -> Sha256Digest:
    """Hash a validated model.

    ``file_digests`` maps referenced files (relative POSIX paths) to their digest.
    ``secret_refs`` maps field paths of ``model`` (``model.params.api_key``) whose value
    came from secret variables to the text hashed instead (``${secret:API_KEY}``).
    ``parts`` is extra ordered records that belong to the hash, such as the attacks a
    campaign selects. Omitting it leaves the payload as ``config`` and ``files`` only.
    """
    config = model.model_dump(mode="json", by_alias=True)
    _strip_excluded(model, config)
    if secret_refs:
        config = substitute_fields(config, secret_refs)
    payload: dict[str, Any] = {"config": config, "files": dict(file_digests or {})}
    if parts is not None:
        payload["parts"] = [dict(part) for part in parts]
    return _sha256(HASH_PREFIX + kind.value.encode() + b"\n" + canonical_bytes(payload))
