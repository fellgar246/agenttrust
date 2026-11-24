"""Numbers as reports show them: one decimal for rates, units always, steady precision."""

from __future__ import annotations

__all__ = ["format_count", "format_duration_ms", "format_percent", "format_usd"]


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
