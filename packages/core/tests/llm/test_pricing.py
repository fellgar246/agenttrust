"""Model prices: the built-in table, dated snapshots and the manifest override."""

from __future__ import annotations

from decimal import Decimal

from agenttrust_core.llm import PRICES, cost_usd, pricing_for
from agenttrust_core.models.config import ModelConfig, ModelPricing
from agenttrust_core.models.domain import TokenUsage


def test_a_listed_model_and_its_snapshots_use_the_table() -> None:
    listed = PRICES[("openai", "gpt-5-mini")]
    assert pricing_for(ModelConfig(provider="openai", name="gpt-5-mini")) == listed
    snapshot = ModelConfig(provider="openai", name="gpt-5-mini-2025-08-07")
    assert pricing_for(snapshot) == listed


def test_an_unknown_model_or_provider_has_no_price() -> None:
    assert pricing_for(ModelConfig(provider="openai", name="gpt-5-minimal")) is None
    assert pricing_for(ModelConfig(provider="anthropic", name="gpt-5-mini")) is None


def test_the_manifest_price_wins() -> None:
    own = ModelPricing(input_usd_per_mtok=Decimal("1"), output_usd_per_mtok=Decimal("4"))
    model = ModelConfig(provider="openai", name="gpt-5-mini", pricing=own)
    assert pricing_for(model) == own


def test_cost_is_per_million_tokens_rounded_to_a_millionth() -> None:
    pricing = ModelPricing(input_usd_per_mtok=Decimal("0.25"), output_usd_per_mtok=Decimal("2"))
    usage = TokenUsage(input_tokens=1_000, output_tokens=500)
    assert cost_usd(pricing, usage) == Decimal("0.001250")
    tiny = TokenUsage(input_tokens=1, output_tokens=0)
    assert cost_usd(pricing, tiny) == Decimal("0.000000")
    assert cost_usd(pricing, TokenUsage(input_tokens=3)) == Decimal("0.000001")
