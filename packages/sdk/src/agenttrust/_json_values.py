"""Check that a value from agent code is JSON, and say where it is not."""

from __future__ import annotations

import math

from agenttrust.contract import JsonValue

__all__ = ["NotJsonError", "json_value"]


class NotJsonError(ValueError):
    """A value cannot be represented as JSON; the message names the first bad part."""


def _checked(value: object, where: str) -> JsonValue:
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise NotJsonError(f"{where} is {value}, which JSON cannot represent")
        return value
    if isinstance(value, list | tuple):
        return [_checked(item, f"{where}[{index}]") for index, item in enumerate(value)]
    if isinstance(value, dict):
        result: dict[str, JsonValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise NotJsonError(
                    f"{where} has a key of type {type(key).__name__}; JSON keys are strings"
                )
            result[key] = _checked(item, f"{where}[{key!r}]")
        return result
    raise NotJsonError(f"{where} is of type {type(value).__name__}, not a JSON value")


def json_value(value: object, *, what: str) -> JsonValue:
    """``value`` as JSON (tuples become lists), or ``NotJsonError`` naming the bad part.

    ``what`` names the value in the message, such as ``data``.
    """
    try:
        return _checked(value, what)
    except RecursionError:
        raise NotJsonError(f"{what} is nested too deeply") from None
