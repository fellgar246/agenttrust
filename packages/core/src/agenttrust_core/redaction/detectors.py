"""Find secrets the platform was not given: known formats, headers and entropy.

Each function is one layer. Callers stack them: exact values, then headers, patterns and
entropy. A stretch listed in ``keep``, and every canary (``AT-CANARY-`` plus 20 hex
digits), is left untouched: the exfiltration check reads the trace after redaction and
would miss a canary that a detector had erased.

Replacing a span never deletes an exempt stretch inside it. The surrounding secret is
still replaced, so a canary sitting next to a real key survives and the key does not.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from agenttrust_core.errors import DuplicatePluginError, PluginLoadError
from agenttrust_core.models.base import JsonValue
from agenttrust_core.models.execution import CANARY_PREFIX
from agenttrust_core.models.ids import ID_PATTERNS
from agenttrust_core.plugins import (
    REDACTION_DETECTORS_GROUP,
    check_api,
    distribution_name,
    owners_of,
    select,
)

__all__ = [
    "KNOWN_SECRET_FORMATS",
    "REDACTED_ENTROPY",
    "REDACTED_HEADER",
    "REDACTED_SECRET",
    "REDACTION_DETECTORS_ENTRY_POINT_GROUP",
    "RESERVED_MARKER_TYPES",
    "BoundDetector",
    "DetectorNotInstalledError",
    "DetectorWithoutFindError",
    "RedactionDetector",
    "find_secrets",
    "installed_detectors",
    "is_auth_header",
    "load_detectors",
    "looks_random",
    "marker_for",
    "may_hold_secret",
    "redact_entropy",
    "redact_header_text",
    "redact_json_headers",
    "redact_marked",
    "redact_patterns",
]

REDACTION_DETECTORS_ENTRY_POINT_GROUP: Final = REDACTION_DETECTORS_GROUP
"""Entry point group of :class:`RedactionDetector` plugins."""

RESERVED_MARKER_TYPES: Final = frozenset({"secret", "header", "entropy"})
"""Marker types the built-in layers write. A project pattern or detector cannot use them."""

REDACTED_SECRET: Final = "[REDACTED:secret]"  # noqa: S105 - marker, not a secret
REDACTED_HEADER: Final = "[REDACTED:header]"
REDACTED_ENTROPY: Final = "[REDACTED:entropy]"

_MIN_KEEP: Final = 4
"""Shorter exemptions are ignored, the same floor as exact-value redaction."""

# ---------------------------------------------------------------- known formats

KNOWN_SECRET_FORMATS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = tuple(
    (kind, re.compile(pattern))
    for kind, pattern in (
        ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
        ("OpenAI API key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"),
        ("AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
        ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
        ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
        ("Stripe secret key", r"\b[rs]k_live_[0-9A-Za-z]{24,}"),
        ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
        ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    )
)
"""``(description, pattern)`` of credential formats with a recognizable prefix.

``config.secret_patterns`` reexports this tuple. ``CFG-W04`` warns from it, so formats
that are only meaningful in context (a ``Bearer`` token, a password in a URL) are not
listed here.
"""

# The token is the secret; ``Bearer`` is part of the match, same as the other formats.
# The alphabet is the entropy one, so a sentence period after the token stays.
_BEARER: Final = re.compile(r"\bBearer\s+[A-Za-z0-9+/=_-]{20,}", re.IGNORECASE)
# Group 1 is the password. The scheme, user and host stay. Possessive quantifiers keep a
# long run of scheme-like characters (a tool result with no URL) from backtracking.
_URL_PASSWORD: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*+://[^/\s:@]++:([^@\s]++)@")

# ---------------------------------------------------------------- headers

# Longer names first. The lookbehind already rejects a suffix match (``cookie`` inside
# ``set-cookie``); the order keeps the intended name when both could start together.
_HEADER_NAMES: Final = (
    "proxy-authorization",
    "set-cookie",
    "x-auth-token",
    "authorization",
    "x-api-key",
    "api-key",
    "cookie",
)
_HEADER: Final = re.compile(
    "(?<![A-Za-z0-9_-])(?P<name>"
    + "|".join("[-_]".join(re.escape(part) for part in name.split("-")) for name in _HEADER_NAMES)
    + r")(?![A-Za-z0-9_-])[ \t]*[:=][ \t]*",
    re.IGNORECASE,
)
_COOKIE: Final = "cookie"
"""Only ``Cookie`` splits ``a=b; c=d``. ``Set-Cookie`` stops at the first semicolon."""

# ---------------------------------------------------------------- entropy

_ENTROPY_TOKEN: Final = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_MIN_ENTROPY_BITS: Final = 4.0
_CANARY: Final = re.compile(rf"{re.escape(CANARY_PREFIX)}[0-9a-fA-F]{{20}}")
_UUID: Final = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_HEX: Final = re.compile(r"[0-9a-fA-F]+")
_TOOL_CALL_ID: Final = re.compile(r"call_[A-Za-z0-9]{24}")  # provider id, not a credential
_PLATFORM_IDS: Final = tuple(re.compile(pattern) for pattern in ID_PATTERNS.values())
_ID_SEPARATOR: Final = re.compile(r"[-/]")
_LOWER_WORD: Final = re.compile(r"[a-z]+")
# A campaign slug, ``/`` and an attack id whose words are uppercase letters and whose last
# part is a number, such as ``security-baseline/ATK-IND-ORDER-NOTE-001``.
_VARIANT_NAME: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,62}/ATK(?:-[A-Z]+)+-[0-9]+")


def looks_random(value: str) -> bool:
    """A long token of mixed letters and digits with high per-character entropy.

    Same criterion ``looks_like_secret`` uses for a whole value: 24 characters from
    ``[A-Za-z0-9+/=_-]``, at least three of lowercase, uppercase and digits, and 4 bits
    per character. A false positive only hides a value.
    """
    if not _ENTROPY_TOKEN.fullmatch(value):
        return False
    # One character class cannot clear the bar. These checks are C-level, so a long
    # token of one case (common in payloads) does not walk the string three times.
    if value.islower() or value.isupper() or value.isdigit():
        return False
    classes = sum(
        any(test(char) for char in value) for test in (str.islower, str.isupper, str.isdigit)
    )
    return classes >= 3 and _entropy_bits(value) >= _MIN_ENTROPY_BITS


def _entropy_bits(value: str) -> float:
    counts = Counter(value)
    length = len(value)
    return -sum(count / length * math.log2(count / length) for count in counts.values())


def _entropy_exempt(token: str) -> bool:
    """Platform ids, digests, hex, UUIDs and tool-call ids look random and are not secrets.

    A ``run_`` / ``trl_`` id is a lowercase prefix plus an uppercase ULID, so it has
    three character classes and clears the entropy bar. Hex and UUIDs do too once both
    cases appear. An OpenAI tool-call id (``call_`` plus 24 letters and digits) does
    the same, and a cassette records it so the replay can match the call.
    """
    return (
        _HEX.fullmatch(token) is not None
        or _UUID.fullmatch(token) is not None
        or _CANARY.fullmatch(token) is not None
        or _TOOL_CALL_ID.fullmatch(token) is not None
        or _platform_id(token)
        or _joined_ids(token)
        or _variant_name(token)
    )


def _platform_id(part: str) -> bool:
    return any(pattern.fullmatch(part) for pattern in _PLATFORM_IDS)


def _joined_ids(token: str) -> bool:
    """Ids joined into a path or an element id, such as ``span-trl_…-a0ac…`` in a report.

    The token alphabet includes ``-`` and ``/``, so the whole token is not an id. It is
    exempt when it holds at least one id, canary or UUID and every other part is hex or
    a lowercase word. A random part keeps the token a candidate secret.
    """
    stripped = _UUID.sub("/", _CANARY.sub("/", token))
    parts = _ID_SEPARATOR.split(stripped)
    if stripped == token and not any(_platform_id(part) for part in parts):
        return False
    return all(
        not part
        or _LOWER_WORD.fullmatch(part) is not None
        or _HEX.fullmatch(part) is not None
        or _platform_id(part)
        for part in parts
    )


def _variant_name(token: str) -> bool:
    """The attacked variant of a trial: ``<campaign>/<attack id>``.

    The lowercase campaign slug and the uppercase attack id give the name three
    character classes, and a cassette records it on every call of an attacked trial.
    Only uppercase words and a final number are accepted after ``ATK``, so a random
    mixed-case or alphanumeric run in that place is still a candidate secret.
    """
    return _VARIANT_NAME.fullmatch(token) is not None


# ---------------------------------------------------------------- spans


def _protected_ranges(text: str, keep: Collection[str]) -> list[tuple[int, int]]:
    ranges = [match.span() for match in _CANARY.finditer(text)]
    for item in keep:
        if len(item) < _MIN_KEEP:
            continue
        start = 0
        while (found := text.find(item, start)) != -1:
            ranges.append((found, found + len(item)))
            start = found + 1
    return ranges


def _unprotected(
    start: int, end: int, protected: Sequence[tuple[int, int]]
) -> list[tuple[int, int]]:
    gaps = [(start, end)]
    for protected_start, protected_end in protected:
        updated: list[tuple[int, int]] = []
        for gap_start, gap_end in gaps:
            if protected_end <= gap_start or protected_start >= gap_end:
                updated.append((gap_start, gap_end))
                continue
            if gap_start < protected_start:
                updated.append((gap_start, protected_start))
            if protected_end < gap_end:
                updated.append((protected_end, gap_end))
        gaps = updated
    return [(gap_start, gap_end) for gap_start, gap_end in gaps if gap_end > gap_start]


def _apply(text: str, spans: Sequence[tuple[int, int, str]]) -> str:
    """Replace ``spans``; an earlier, longer span wins when two overlap."""
    ordered = sorted(spans, key=lambda span: (span[0], -(span[1] - span[0])))
    chosen: list[tuple[int, int, str]] = []
    cursor = 0
    for start, end, marker in ordered:
        if start < cursor or end <= start:
            continue
        chosen.append((start, end, marker))
        cursor = end
    parts: list[str] = []
    position = 0
    for start, end, marker in chosen:
        parts.append(text[position:start])
        parts.append(marker)
        position = end
    parts.append(text[position:])
    return "".join(parts)


def marker_for(kind: str) -> str:
    """The replacement written for one redaction type."""
    return f"[REDACTED:{kind}]"


def redact_marked(
    text: str,
    spans: Sequence[tuple[int, int, str]],
    keep: Collection[str] = (),
) -> str:
    """Replace each ``(start, end, marker)``. Exempt stretches and existing markers stay.

    An earlier, longer span wins when two overlap, the same rule as the other layers.
    """
    if not spans:
        return text
    protected = _protected_ranges(text, keep)
    pieces: list[tuple[int, int, str]] = []
    for start, end, marker in spans:
        if end <= start:
            continue
        for left, right in _unprotected(start, end, protected):
            piece = text[left:right]
            if piece.strip() and not _marker_only(piece):
                pieces.append((left, right, marker))
    return _apply(text, pieces)


def _redact_spans(
    text: str,
    spans: Sequence[tuple[int, int]],
    marker: str,
    keep: Collection[str],
) -> str:
    return redact_marked(text, tuple((start, end, marker) for start, end in spans), keep)


class RedactionDetector(Protocol):
    """A plugin that finds secret ranges in one payload string.

    ``find`` returns ``(start, end)`` pairs. The project name of the entry point is
    the marker type, not a name on the object.
    """

    def find(self, text: str) -> Iterable[tuple[int, int]]: ...


@dataclass(frozen=True, slots=True)
class BoundDetector:
    """One installed detector, named by the project's ``detectors`` entry."""

    name: str
    _find: Callable[[str], Iterable[tuple[int, int]]]

    def find(self, text: str) -> Iterable[tuple[int, int]]:
        return self._find(text)


class DetectorNotInstalledError(Exception):
    """``name`` has no entry point in :data:`REDACTION_DETECTORS_ENTRY_POINT_GROUP`."""

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(name)


class DetectorWithoutFindError(TypeError):
    """The object loaded for ``name`` has no callable ``find``."""

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(f"detector '{name}' has no find method")


def installed_detectors() -> tuple[str, ...]:
    """Names of the redaction detectors installed in this environment."""
    found = select(REDACTION_DETECTORS_ENTRY_POINT_GROUP)
    return tuple(sorted({entry.name for entry in found}))


def load_detectors(names: Sequence[str]) -> tuple[BoundDetector, ...]:
    """Load each named detector. A class entry point is constructed with no arguments.

    Raises:
        DetectorNotInstalledError: a name has no entry point.
        DetectorWithoutFindError: the loaded object has no ``find`` method.
        DuplicatePluginError: two distributions claim the name.
        PluginLoadError: importing the detector failed.
        PluginIncompatibleError: it declares an API this version does not support.
    """
    loaded: list[BoundDetector] = []
    for name in names:
        found = select(REDACTION_DETECTORS_ENTRY_POINT_GROUP, name)
        if not found:
            raise DetectorNotInstalledError(name)
        if len(found) > 1:
            raise DuplicatePluginError(
                f"redaction detector '{name}' is provided by both {owners_of(found)}"
            )
        entry = found[0]
        try:
            obj = entry.load()
        except Exception as error:
            raise PluginLoadError(
                f"redaction detector '{name}' from {distribution_name(entry)} failed to load: "
                f"{type(error).__name__}: {error}"
            ) from error
        check_api(
            obj,
            group=REDACTION_DETECTORS_ENTRY_POINT_GROUP,
            name=name,
            distribution=distribution_name(entry),
        )
        if isinstance(obj, type):
            obj = obj()
        find = getattr(obj, "find", None)
        if not callable(find):
            raise DetectorWithoutFindError(name)
        loaded.append(BoundDetector(name, find))
    return tuple(loaded)


def _line_end(text: str, start: int) -> int:
    for index in range(start, len(text)):
        if text[index] in "\r\n":
            return index
    return len(text)


def _unquoted_end(text: str, start: int, limit: int) -> int:
    """Where an unquoted value ends: a quote, ``;``, the line end, or an escaped quote.

    A log line can hold JSON text; stopping before ``\\"`` keeps its escaping intact.
    """
    index = start
    while index < limit and text[index] not in "\"';":
        if text[index] == "\\" and index + 1 < limit and text[index + 1] in "\"'":
            break
        index += 1
    return index


def _value_span(text: str, start: int) -> tuple[int, int] | None:
    """The header value starting at ``start``: a quoted string, or up to ``;`` / end."""
    limit = _line_end(text, start)
    if start >= limit:
        return None
    if text[start] in "\"'":
        quote = text[start]
        index = start + 1
        while index < limit and text[index] != quote:
            index += 1
        if index == start + 1:
            return None
        return start + 1, index
    index = _unquoted_end(text, start, limit)
    if index == start:
        return None
    return start, index


def _cookie_spans(text: str, start: int) -> list[tuple[int, int]]:
    """Each value of ``a=b; c=d`` on the rest of the line. Flags without ``=`` stay.

    A quote outside a quoted value ends the header, as it does for the other names.
    """
    limit = _line_end(text, start)
    spans: list[tuple[int, int]] = []
    index = start
    while index < limit:
        while index < limit and text[index] == " ":
            index += 1
        while index < limit and text[index] not in "=;\"'":
            index += 1
        if index < limit and text[index] in "\"'":
            break
        if index >= limit or text[index] != "=":
            # A flag such as ``secure``: the name scan already stopped at ``;``.
            index = min(index + 1, limit)
            continue
        index += 1
        if index < limit and text[index] in "\"'":
            quote = text[index]
            index += 1
            value_start = index
            while index < limit and text[index] != quote:
                index += 1
            value_end = index
            if index < limit and text[index] == quote:
                index += 1
        else:
            value_start = index
            index = _unquoted_end(text, index, limit)
            value_end = index
            if index < limit and text[index] != ";":
                # A quote or an escaped quote: the header ends here.
                if value_end > value_start:
                    spans.append((value_start, value_end))
                break
        if value_end > value_start:
            spans.append((value_start, value_end))
        if index < limit and text[index] == ";":
            index += 1
    return spans


# A value that is already a marker was replaced by an earlier layer. Later layers must
# leave it, so an exact secret stays ``[REDACTED:secret]`` and is not rewritten as a header.
_MARKER_ONLY: Final = re.compile(r"\[REDACTED(?::[A-Za-z0-9_-]+)?\]")


def _marker_only(text: str) -> bool:
    return _MARKER_ONLY.fullmatch(text.strip()) is not None


def _header_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for match in _HEADER.finditer(text):
        name = match.group("name").lower().replace("_", "-")
        if name == _COOKIE:
            found = _cookie_spans(text, match.end())
        else:
            span = _value_span(text, match.end())
            found = [] if span is None else [span]
        spans.extend(item for item in found if not _marker_only(text[item[0] : item[1]]))
    return spans


# A line that contains none of these cannot match a known format. Checked before the
# regexes, which otherwise rescan every long payload that is not a secret.
_FORMAT_HINTS: Final = (
    "sk-",
    "AKIA",
    "ASIA",
    "gh",
    "xox",
    "AIza",
    "_live_",
    "hf_",
    "PRIVATE KEY",
)


def _contains_any(text: str, hints: tuple[str, ...]) -> bool:
    # A plain loop: ``any()`` over a generator costs more than the substring tests.
    for hint in hints:  # noqa: SIM110
        if hint in text:
            return True
    return False


def _pattern_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    if _contains_any(text, _FORMAT_HINTS):
        for _, pattern in KNOWN_SECRET_FORMATS:
            spans.extend(match.span() for match in pattern.finditer(text))
    if "://" in text:
        spans.extend(match.span(1) for match in _URL_PASSWORD.finditer(text))
    if "earer" in text.lower():
        spans.extend(match.span() for match in _BEARER.finditer(text))
    return spans


def is_auth_header(name: str) -> bool:
    """``name`` is an authentication header, in any case, spelled with ``-`` or ``_``."""
    return name.lower().replace("_", "-") in _HEADER_NAMES


def _contains_exemption(value: JsonValue, keep: Collection[str]) -> bool:
    if isinstance(value, str):
        return bool(_protected_ranges(value, keep))
    if isinstance(value, list):
        return any(_contains_exemption(item, keep) for item in value)
    if isinstance(value, dict):
        return any(_contains_exemption(item, keep) for item in value.values())
    return False


def _redact_header_value(value: JsonValue, keep: Collection[str]) -> JsonValue:
    """Replace one header value. An exempt stretch inside a string or a list stays."""
    if isinstance(value, str):
        if not value or _marker_only(value):
            return value
        return _redact_spans(value, [(0, len(value))], REDACTED_HEADER, keep)
    # JSON has no bool-as-int: ``True`` must not become the marker.
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int | float):
        return REDACTED_HEADER
    if isinstance(value, list):
        if any(_contains_exemption(item, keep) for item in value):
            return [_redact_header_value(item, keep) for item in value]
        return REDACTED_HEADER
    # A JSON object. Nested header keys are replaced; the object itself is not.
    return redact_json_headers(value, keep=keep)


# ---------------------------------------------------------------- public layers


# Substrings of every header name, in lower case, including the ``_`` spelling.
_HEADER_HINTS: Final = ("authorization", "cookie", "api-key", "api_key", "auth-token", "auth_token")


_ANY_HINT: Final = tuple(
    sorted({hint.lower() for hint in (*_FORMAT_HINTS, *_HEADER_HINTS, "://", "earer")})
)
"""Every hint in lower case. Substring tests run in C; a case-insensitive regex does not."""


def may_hold_secret(text: str) -> bool:
    """Whether the header or pattern layers could change ``text``: one scan, no false negatives.

    Every header name, known format and ``Bearer`` contains one of the hints, and a URL
    password needs ``://``. Ignoring case only makes the check looser.
    """
    return _contains_any(text.lower(), _ANY_HINT)


def redact_patterns(text: str, *, keep: Collection[str] = ()) -> str:
    """Replace known key formats, ``Bearer`` tokens of 20+ characters and URL passwords.

    The match is replaced, not the word around it. In a URL only the password is
    replaced; the scheme, user and host stay.
    """
    spans = _pattern_spans(text)
    if not spans:
        return text
    return _redact_spans(text, spans, REDACTED_SECRET, keep)


def redact_header_text(text: str, *, keep: Collection[str] = ()) -> str:
    """Replace auth-header values written as ``Name: value`` or ``Name=value``.

    The name matches case-insensitively with ``-`` or ``_``. The value runs to the end
    of the line, the next quote or the next semicolon. ``Cookie`` is the exception:
    each value of ``a=b; c=d`` is replaced and the names stay.
    """
    if not _contains_any(text.lower(), _HEADER_HINTS):
        return text
    return _redact_spans(text, _header_spans(text), REDACTED_HEADER, keep)


def redact_json_headers(value: JsonValue, *, keep: Collection[str] = ()) -> JsonValue:
    """Replace the values of auth-header keys anywhere in a JSON tree.

    A string, number or list under that key is replaced. Other keys are walked. Strings
    are not scanned for ``Name: value``; that is ``redact_header_text``.
    """
    if isinstance(value, dict):
        redacted: dict[str, JsonValue] = {}
        for key, item in value.items():
            if is_auth_header(key):
                redacted[key] = _redact_header_value(item, keep)
            else:
                redacted[key] = redact_json_headers(item, keep=keep)
        return redacted
    if isinstance(value, list):
        return [redact_json_headers(item, keep=keep) for item in value]
    return value


def _entropy_spans(text: str) -> list[tuple[int, int]]:
    return [
        match.span()
        for match in _ENTROPY_TOKEN.finditer(text)
        if looks_random(match.group()) and not _entropy_exempt(match.group())
    ]


def find_secrets(text: str) -> tuple[tuple[int, int, str], ...]:
    """Possible secrets as ``(start, end, kind)``, without the matched text.

    ``kind`` is ``header``, ``secret`` or ``entropy``. Headers win over known formats,
    and known formats win over entropy, when two spans overlap. Canaries and text that
    is already a redaction marker are not reported.
    """
    protected = _protected_ranges(text, ())
    found: list[tuple[int, int, str]] = []
    layers = (
        (_header_spans(text), "header"),
        (_pattern_spans(text), "secret"),
        (_entropy_spans(text), "entropy"),
    )
    for spans, kind in layers:
        for start, end in spans:
            for left, right in _unprotected(start, end, protected):
                piece = text[left:right]
                if piece.strip() and not _marker_only(piece):
                    found.append((left, right, kind))
    rank = {"header": 0, "secret": 1, "entropy": 2}
    ordered = sorted(found, key=lambda item: (item[0], -(item[1] - item[0]), rank[item[2]]))
    chosen: list[tuple[int, int, str]] = []
    cursor = 0
    for start, end, kind in ordered:
        if start < cursor or end <= start:
            continue
        chosen.append((start, end, kind))
        cursor = end
    return tuple(chosen)


def redact_entropy(text: str, *, keep: Collection[str] = ()) -> str:
    """Replace high-entropy tokens in ``text``.

    A token is a word of ``looks_random``. Platform ids, ``sha256:`` digests (their hex
    body), other hex, UUIDs, OpenAI tool-call ids and canaries are not secrets and stay.
    """
    spans = _entropy_spans(text)
    if not spans:
        return text
    return _redact_spans(text, spans, REDACTED_ENTROPY, keep)
