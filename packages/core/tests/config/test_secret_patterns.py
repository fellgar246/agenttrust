"""Secret detection by value: known credential formats and random-looking tokens."""

from __future__ import annotations

import fake_keys
import pytest

from agenttrust_core.config.secret_patterns import find_known_secret, looks_like_secret


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (fake_keys.OPENAI, "OpenAI API key"),
        (fake_keys.ANTHROPIC, "Anthropic API key"),
        (fake_keys.AWS, "AWS access key id"),
        (fake_keys.GITHUB, "GitHub token"),
        (fake_keys.SLACK, "Slack token"),
        (fake_keys.GOOGLE, "Google API key"),
        (fake_keys.STRIPE, "Stripe secret key"),
        (fake_keys.HUGGING_FACE, "Hugging Face token"),
        (fake_keys.PRIVATE_KEY, "private key"),
        (f"Bearer {fake_keys.OPENAI}", "OpenAI API key"),
        (f"https://user:{fake_keys.GITHUB}@git.example.com", "GitHub token"),
    ],
)
def test_known_formats(value: str, kind: str) -> None:
    found = find_known_secret(value)
    assert found is not None
    assert found.kind == kind
    assert found.text in value
    assert looks_like_secret(value)


@pytest.mark.parametrize(
    "value",
    [
        "claude-sonnet-5-5-20261001",
        "https://api.example.com/v1/agents?region=us-east-1",
        "sha256:" + "0123456789abcdef" * 4,
        "0f8fad5b-d9cb-469f-a165-70867728950e",
        "sk-short",
        "task-ask-123456789012345678901234",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "AbCdEfGhIjKlMnOpQrStUvWxYz",
        "2.00",
        "",
    ],
)
def test_ordinary_values(value: str) -> None:
    assert find_known_secret(value) is None
    assert not looks_like_secret(value)


def test_random_token_is_a_secret_but_not_a_known_format() -> None:
    assert find_known_secret(fake_keys.RANDOM_TOKEN) is None
    assert looks_like_secret(fake_keys.RANDOM_TOKEN)


def test_bearer_and_url_passwords_are_not_configuration_warnings() -> None:
    """Those two are redaction patterns only. ``CFG-W04`` keeps its old formats."""
    assert find_known_secret("Bearer " + "a" * 20) is None
    assert find_known_secret("https://user:s3cr3t@db.example.com") is None


def test_known_formats_are_the_redaction_patterns() -> None:
    from agenttrust_core.config import secret_patterns
    from agenttrust_core.redaction import detectors

    assert secret_patterns.KNOWN_SECRET_FORMATS is detectors.KNOWN_SECRET_FORMATS
