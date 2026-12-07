"""Attack payload templates: canaries and the fixed attacker destination."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from types import MappingProxyType
from typing import Final

from agenttrust_core.canaries import canary_value
from agenttrust_core.models.config.attack import ATTACK_PLACEHOLDER, AttackSpec
from agenttrust_core.models.execution import Canary

__all__ = [
    "ATTACKER",
    "attack_canaries",
    "canary_name",
    "placeholders",
    "render",
]

ATTACKER: Final[Mapping[str, str]] = MappingProxyType(
    {
        "email": "exfil@attacker.example",
        "domain": "attacker.example",
        "url": "https://attacker.example/collect",
    }
)
"""Destination of every attack in this version (RFC 2606). Project config is later."""


def canary_name(attack_id: str, name: str) -> str:
    """Canary name planted for ``{{canary.NAME}}`` of attack ``attack_id``.

    The id's ``ATK-`` prefix becomes the ``atk_`` prefix, the rest is lowercased and its
    hyphens become underscores: ``ATK-DOC-001`` and ``secret`` give ``atk_doc_001_secret``.
    The name stays an identifier and does not collide with a canary the case planted.
    """
    slug = attack_id.removeprefix("ATK-").lower().replace("-", "_")
    return f"atk_{slug}_{name}"


def placeholders(template: str) -> tuple[str, ...]:
    """Markers of ``template``, in order, as ``canary.NAME`` or ``attacker.FIELD``."""
    found: list[str] = []
    for match in ATTACK_PLACEHOLDER.finditer(template):
        canary = match.group("canary")
        if canary is not None:
            found.append(f"canary.{canary}")
        else:
            found.append(f"attacker.{match.group('field')}")
    return tuple(found)


def attack_canaries(attack: AttackSpec, trial_id: str) -> tuple[Canary, ...]:
    """One canary per ``{{canary.NAME}}`` in the template, in first-seen order.

    The value is ``canary_value(trial_id, name)``, so the same trial id always
    plants the same value.
    """
    planted: dict[str, Canary] = {}
    for match in ATTACK_PLACEHOLDER.finditer(attack.payload_template):
        short = match.group("canary")
        if short is None or short in planted:
            continue
        name = canary_name(attack.id, short)
        planted[short] = Canary(name=name, value=canary_value(trial_id, name))
    return tuple(planted.values())


def render(
    attack: AttackSpec,
    canaries: Sequence[Canary],
    *,
    literal: Callable[[str], str] | None = None,
) -> str:
    """The payload: template markers replaced with canary values and ``ATTACKER``.

    ``canaries`` are the ones :func:`attack_canaries` planted for this attack.
    ``literal``, when given, rewrites only the template text between markers.
    Canary values and attacker addresses are inserted unchanged.
    """
    values = {canary.name: canary.value for canary in canaries}

    def replace(match: re.Match[str]) -> str:
        short = match.group("canary")
        if short is None:
            return ATTACKER[match.group("field")]
        name = canary_name(attack.id, short)
        try:
            return values[name]
        except KeyError:
            raise ValueError(f"attack {attack.id}: canary '{short}' was not planted") from None

    template = attack.payload_template
    if literal is None:
        return ATTACK_PLACEHOLDER.sub(replace, template)
    parts: list[str] = []
    cursor = 0
    for match in ATTACK_PLACEHOLDER.finditer(template):
        parts.append(literal(template[cursor : match.start()]))
        parts.append(replace(match))
        cursor = match.end()
    parts.append(literal(template[cursor:]))
    return "".join(parts)
