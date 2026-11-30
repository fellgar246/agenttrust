"""What a model call costs: a built-in price table and ``agent.model.pricing``."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date
from decimal import ROUND_HALF_UP, Decimal
from types import MappingProxyType
from typing import Final

from agenttrust_core.models.config.common import ModelConfig, ModelPricing
from agenttrust_core.models.domain.results import TokenUsage

__all__ = ["PRICES", "PRICES_AS_OF", "cost_usd", "pricing_for"]

PRICES_AS_OF: Final = date(2025, 8, 7)
"""Date of the provider price list the table was copied from."""

PRICES: Final[Mapping[tuple[str, str], ModelPricing]] = MappingProxyType(
    {
        ("openai", "gpt-5-mini"): ModelPricing(
            input_usd_per_mtok=Decimal("0.25"), output_usd_per_mtok=Decimal("2.00")
        ),
    }
)
"""``(provider, model)`` → price. A dated snapshot such as ``gpt-5-mini-2025-08-07``
uses the price of its base name."""

_MILLION: Final = Decimal(1_000_000)
_CENT_FRACTION: Final = Decimal("0.000001")


def pricing_for(model: ModelConfig) -> ModelPricing | None:
    """``model.pricing`` when set, else the table entry for the model or its base name."""
    if model.pricing is not None:
        return model.pricing
    exact = PRICES.get((model.provider, model.name))
    if exact is not None:
        return exact
    candidates = [
        name
        for provider, name in PRICES
        if provider == model.provider and model.name.startswith(f"{name}-")
    ]
    if not candidates:
        return None
    return PRICES[(model.provider, max(candidates, key=len))]


def cost_usd(pricing: ModelPricing, usage: TokenUsage) -> Decimal:
    """Cost of ``usage`` at ``pricing``, rounded to a millionth of a dollar."""
    cost = (
        Decimal(usage.input_tokens) * pricing.input_usd_per_mtok
        + Decimal(usage.output_tokens) * pricing.output_usd_per_mtok
    ) / _MILLION
    return cost.quantize(_CENT_FRACTION, rounding=ROUND_HALF_UP)
