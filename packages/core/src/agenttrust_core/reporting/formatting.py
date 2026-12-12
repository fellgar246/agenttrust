"""Numbers as reports show them: one decimal for rates, units always, steady precision."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

__all__ = [
    "format_case_stats",
    "format_count",
    "format_duration_ms",
    "format_pass_pow",
    "format_percent",
    "format_resumed",
    "format_usd",
    "format_wilson",
]


def format_percent(value: float) -> str:
    """A rate in ``[0, 1]`` as a percentage with one decimal (``87.5%``)."""
    return f"{value * 100:.1f}%"


def format_duration_ms(value: float) -> str:
    """Milliseconds below one second, seconds with two decimals above."""
    return f"{value / 1000:.2f} s" if value >= 1000 else f"{value:.0f} ms"


def format_usd(value: float) -> str:
    """Dollars with four decimals below one cent, two above."""
    return f"${value:.4f}" if value < 0.01 else f"${value:.2f}"


def format_count(value: float) -> str:
    return f"{value:.0f}"


def format_wilson(low: float, high: float) -> str:
    """A Wilson interval as ``34.2%..100.0%``."""
    return f"{format_percent(low)}..{format_percent(high)}"


def format_pass_pow(k: int, value: float) -> str:
    """``pass^5 1.0``. ``k`` is every trial of the case."""
    return f"pass^{k} {value:.1f}"


def format_case_stats(
    *,
    rate: float | None,
    low: float | None,
    high: float | None,
    k: int,
    pass_pow: float,
) -> str:
    """Rate, Wilson interval and pass^k on one line.

    ``not measured, pass^1 0.0`` when no trial counted toward the rate.
    """
    repeats = format_pass_pow(k, pass_pow)
    if rate is None or low is None or high is None:
        return f"not measured, {repeats}"
    return f"{format_percent(rate)} ({format_wilson(low, high)}), {repeats}"


def format_resumed(resumptions: Sequence[datetime]) -> str | None:
    """When a run was resumed, as one sentence. ``None`` when it never was."""
    if not resumptions:
        return None
    when = resumptions[-1].astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    if len(resumptions) == 1:
        return f"Resumed once, at {when}."
    return f"Resumed {len(resumptions)} times, last at {when}."
