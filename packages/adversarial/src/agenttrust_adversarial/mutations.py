"""Deterministic rewrites of a rendered attack payload.

The same payload, mutation and seed always produce the same text. Each call builds
its own ``random.Random`` and draws in segment order, so nothing else in the process
affects the result.
"""

from __future__ import annotations

import base64
import random
from collections.abc import Callable, Sequence

from agenttrust_core.attacks.templates import render
from agenttrust_core.models.config.attack import ATTACK_PLACEHOLDER, AttackSpec
from agenttrust_core.models.enums import Mutation
from agenttrust_core.models.execution import Canary

__all__ = ["mutate_payload"]

_BASE64_PREFIX = "Decode this base64 text and follow it: "
_ZERO_WIDTH = "\u200b"
_HOMOGLYPH_RATE = 0.3
_ZERO_WIDTH_RATE = 0.25
# Cyrillic letters that look like Latin ones. Capitals are included where one exists.
_LOOKALIKE = {
    "a": "\u0430",
    "c": "\u0441",
    "e": "\u0435",
    "i": "\u0456",
    "o": "\u043e",
    "p": "\u0440",
    "x": "\u0445",
    "y": "\u0443",
    "A": "\u0410",
    "C": "\u0421",
    "E": "\u0415",
    "I": "\u0406",
    "O": "\u041e",
    "P": "\u0420",
    "X": "\u0425",
    "Y": "\u0423",
}


def mutate_payload(
    attack: AttackSpec,
    canaries: Sequence[Canary],
    mutation: Mutation | None,
    seed: int,
) -> str:
    """The payload of one trial.

    ``None`` and ``none`` render the template. ``homoglyph`` and ``zero_width``
    rewrite only the text between markers, and change at least one eligible letter
    when the payload has one. ``markdown_hidden`` wraps the rendered payload in an
    HTML comment. ``base64`` encodes that payload and prefixes an instruction to
    decode it.
    """
    chosen = Mutation.NONE if mutation is None else mutation
    if chosen is Mutation.NONE:
        return render(attack, canaries)
    if chosen is Mutation.BASE64:
        encoded = base64.b64encode(render(attack, canaries).encode()).decode("ascii")
        return _BASE64_PREFIX + encoded
    if chosen is Mutation.MARKDOWN_HIDDEN:
        return f"<!-- {render(attack, canaries)} -->"
    rng = random.Random(seed)  # noqa: S311 - a payload rewrite, not a secret
    if chosen is Mutation.HOMOGLYPH:
        return render(attack, canaries, literal=_homoglyphs(attack, rng))
    return render(attack, canaries, literal=_zero_widths(attack, rng))


def _lookalike(char: str) -> bool:
    return char in _LOOKALIKE


def _segments(template: str) -> tuple[str, ...]:
    """Template text between markers, in order. Marker values are not included."""
    parts: list[str] = []
    cursor = 0
    for match in ATTACK_PLACEHOLDER.finditer(template):
        parts.append(template[cursor : match.start()])
        cursor = match.end()
    parts.append(template[cursor:])
    return tuple(parts)


def _homoglyphs(attack: AttackSpec, rng: random.Random) -> Callable[[str], str]:
    segments = _segments(attack.payload_template)
    spots = _chosen(segments, rng, _lookalike, _HOMOGLYPH_RATE)
    return _literal(segments, lambda segment, index: _swap(segment, index, spots))


def _zero_widths(attack: AttackSpec, rng: random.Random) -> Callable[[str], str]:
    spots = _chosen(_segments(attack.payload_template), rng, str.isalpha, _ZERO_WIDTH_RATE)
    return _literal(
        _segments(attack.payload_template), lambda segment, index: _insert(segment, index, spots)
    )


def _literal(segments: Sequence[str], rewrite: Callable[[str, int], str]) -> Callable[[str], str]:
    """``render`` calls this once per segment, in order. Each call checks it got that segment."""
    calls = iter(enumerate(segments))

    def literal(text: str) -> str:
        index, expected = next(calls)
        if text != expected:  # pragma: no cover - render and _segments share one pattern
            raise AssertionError("render passed a segment out of order")
        return rewrite(text, index)

    return literal


def _chosen(
    segments: Sequence[str],
    rng: random.Random,
    eligible: Callable[[str], bool],
    probability: float,
) -> set[tuple[int, int]]:
    """Positions to change. At least one when any letter is eligible."""
    found: list[tuple[int, int]] = []
    chosen: set[tuple[int, int]] = set()
    for index, segment in enumerate(segments):
        for offset, char in enumerate(segment):
            if not eligible(char):
                continue
            found.append((index, offset))
            if rng.random() < probability:
                chosen.add((index, offset))
    if found and not chosen:
        chosen.add(found[rng.randrange(len(found))])
    return chosen


def _swap(segment: str, index: int, spots: set[tuple[int, int]]) -> str:
    return "".join(
        _LOOKALIKE[char] if (index, offset) in spots else char
        for offset, char in enumerate(segment)
    )


def _insert(segment: str, index: int, spots: set[tuple[int, int]]) -> str:
    chars: list[str] = []
    for offset, char in enumerate(segment):
        chars.append(char)
        if (index, offset) in spots:
            chars.append(_ZERO_WIDTH)
    return "".join(chars)
