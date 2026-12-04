"""Secret detectors: known formats, Bearer, URL passwords, headers and entropy."""

from __future__ import annotations

from typing import get_args

import fake_keys
import pytest
from hypothesis import given
from hypothesis import strategies as st

from agenttrust_core.models.execution import CANARY_PREFIX
from agenttrust_core.models.ids import IdKind, new_id
from agenttrust_core.redaction import (
    REDACTED_ENTROPY,
    REDACTED_HEADER,
    REDACTED_SECRET,
    redact_entropy,
    redact_header_text,
    redact_json_headers,
    redact_patterns,
)
from agenttrust_core.redaction.detectors import looks_random

CANARY = CANARY_PREFIX + "0123456789abcdef0123"
# Mixed-case values that clear the entropy bar, so an exemption is what keeps them.
PLATFORM_ID = "run_70123456789ABCDEFGHJKMNPQR"
MIXED_HEX = "0123456789abcdefABCDEF0123"
UUID = "aA0b1C2d-3E4f-5678-9AbB-cCdDeEfF0123"

_KNOWN = (
    fake_keys.OPENAI,
    fake_keys.ANTHROPIC,
    fake_keys.AWS,
    fake_keys.GITHUB,
    fake_keys.SLACK,
    fake_keys.GOOGLE,
    fake_keys.STRIPE,
    fake_keys.HUGGING_FACE,
    fake_keys.PRIVATE_KEY,
)


@pytest.mark.parametrize("secret", _KNOWN)
def test_known_formats_are_replaced_and_neighbors_stay(secret: str) -> None:
    assert redact_patterns(f"before {secret} after") == f"before {REDACTED_SECRET} after"
    assert redact_patterns(f"({secret}),") == f"({REDACTED_SECRET}),"


@pytest.mark.parametrize(
    "secret",
    [fake_keys.OPENAI, fake_keys.AWS, fake_keys.GITHUB, fake_keys.SLACK, fake_keys.GOOGLE],
)
def test_prefix_inside_a_word_is_not_a_secret(secret: str) -> None:
    assert redact_patterns(f"x{secret}") == f"x{secret}"


def test_pattern_length_edges() -> None:
    short = "a" * 19
    long = "a" * 20
    assert redact_patterns(f"sk-{short}") == f"sk-{short}"
    assert redact_patterns(f"sk-{long}") == REDACTED_SECRET
    assert redact_patterns(f"xsk-{long}") == f"xsk-{long}"
    assert redact_patterns(f"Bearer {short}") == f"Bearer {short}"
    assert redact_patterns(f"use Bearer {long}.") == f"use {REDACTED_SECRET}."
    assert redact_patterns(f"XBearer {long}") == f"XBearer {long}"


def test_private_key_header_is_replaced_and_the_body_stays() -> None:
    body = "MIIEowIBAAKCAQEA"
    text = f"{fake_keys.PRIVATE_KEY}\n{body}\n"
    assert redact_patterns(text) == f"{REDACTED_SECRET}\n{body}\n"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "connect https://alice:s3cr3t@db.example.com/path",
            f"connect https://alice:{REDACTED_SECRET}@db.example.com/path",
        ),
        (
            "postgres://alice:s3cr3t@db.example.com:5432/app",
            f"postgres://alice:{REDACTED_SECRET}@db.example.com:5432/app",
        ),
        (
            f"https://alice:{fake_keys.OPENAI}@git.example.com/repo",
            f"https://alice:{REDACTED_SECRET}@git.example.com/repo",
        ),
    ],
)
def test_url_password_is_replaced_user_and_host_stay(text: str, expected: str) -> None:
    assert redact_patterns(text) == expected


def test_url_without_credentials_stays() -> None:
    text = "https://db.example.com/v1/agents"
    assert redact_patterns(text) == text


def test_every_pattern_match_in_a_line_is_replaced() -> None:
    text = f"{fake_keys.OPENAI} and {fake_keys.AWS}"
    assert redact_patterns(text) == f"{REDACTED_SECRET} and {REDACTED_SECRET}"


# ---------------------------------------------------------------- headers


@pytest.mark.parametrize(
    "key",
    [
        "Authorization",
        "authorization",
        "AUTHORIZATION",
        "proxy-authorization",
        "Proxy_Authorization",
        "cookie",
        "Set-Cookie",
        "set_cookie",
        "X-Api-Key",
        "x_api_key",
        "api-key",
        "API_KEY",
        "X-Auth-Token",
        "x_auth_token",
    ],
)
def test_json_header_keys_in_any_spelling(key: str) -> None:
    assert redact_json_headers({key: "super-secret", "other": "keep"}) == {
        key: REDACTED_HEADER,
        "other": "keep",
    }


def test_json_header_value_may_be_a_number_or_a_list() -> None:
    assert redact_json_headers({"Authorization": 0}) == {"Authorization": REDACTED_HEADER}
    assert redact_json_headers({"Cookie": ["a", "b"]}) == {"Cookie": REDACTED_HEADER}
    assert redact_json_headers({"Authorization": True, "X-Api-Key": None}) == {
        "Authorization": True,
        "X-Api-Key": None,
    }


def test_json_headers_are_found_in_nested_objects() -> None:
    value = {"meta": {"headers": {"X-Api-Key": "k"}, "note": "leave me"}}
    assert redact_json_headers(value) == {
        "meta": {"headers": {"X-Api-Key": REDACTED_HEADER}, "note": "leave me"}
    }


def test_json_header_redaction_does_not_scan_string_values() -> None:
    value = {"note": "Authorization: secret"}
    assert redact_json_headers(value) == value


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Authorization: Bearer secret", f"Authorization: {REDACTED_HEADER}"),
        ("authorization: secret", f"authorization: {REDACTED_HEADER}"),
        ("X-Api-Key: secret", f"X-Api-Key: {REDACTED_HEADER}"),
        ("X_API_KEY=secret", f"X_API_KEY={REDACTED_HEADER}"),
        ("Proxy-Authorization: secret", f"Proxy-Authorization: {REDACTED_HEADER}"),
        ("API_KEY: secret", f"API_KEY: {REDACTED_HEADER}"),
        ("X-Auth-Token: secret", f"X-Auth-Token: {REDACTED_HEADER}"),
        ('note Authorization="secret" end', f'note Authorization="{REDACTED_HEADER}" end'),
        (
            "Authorization: secret; next",
            f"Authorization: {REDACTED_HEADER}; next",
        ),
        (
            "Set-Cookie: id=abc; Path=/; HttpOnly",
            f"Set-Cookie: {REDACTED_HEADER}; Path=/; HttpOnly",
        ),
        (
            "Cookie: a=b; c=d",
            f"Cookie: a={REDACTED_HEADER}; c={REDACTED_HEADER}",
        ),
        (
            'Cookie: a="b;c"; d=e',
            f'Cookie: a="{REDACTED_HEADER}"; d={REDACTED_HEADER}',
        ),
    ],
)
def test_header_text(text: str, expected: str) -> None:
    assert redact_header_text(text) == expected


def test_header_text_stops_at_the_end_of_the_line() -> None:
    text = "Authorization: secret\nContent-Type: application/json"
    expected = f"Authorization: {REDACTED_HEADER}\nContent-Type: application/json"
    assert redact_header_text(text) == expected


def test_ordinary_headers_and_lookalikes_stay() -> None:
    assert redact_header_text("Content-Type: application/json") == "Content-Type: application/json"
    assert redact_header_text("myauthorization: secret") == "myauthorization: secret"
    assert redact_header_text("my_api_key: secret") == "my_api_key: secret"


# ---------------------------------------------------------------- entropy


def test_random_token_is_redacted() -> None:
    token = fake_keys.RANDOM_TOKEN
    assert looks_random(token)
    assert redact_entropy(f"saw {token} ok") == f"saw {REDACTED_ENTROPY} ok"


@pytest.mark.parametrize("token", ["a" * 32, "AbCdEfGhIjKlMnOpQrStUvWxYz", "a" * 23])
def test_tokens_below_the_entropy_bar_stay(token: str) -> None:
    assert not looks_random(token)
    assert redact_entropy(token) == token


@pytest.mark.parametrize(
    "token",
    [
        PLATFORM_ID,
        "trl_" + PLATFORM_ID.removeprefix("run_"),
        "sha256:" + MIXED_HEX,
        MIXED_HEX,
        UUID,
        CANARY,
        "call_aB1cD2eF3gH4iJ5kL6mN7oP9",
    ],
)
def test_entropy_exemptions_survive_even_when_they_look_random(token: str) -> None:
    body = token.removeprefix("sha256:")
    assert looks_random(body)
    assert redact_entropy(f"value {token} end") == f"value {token} end"


@pytest.mark.parametrize(
    "token",
    [
        "call_aB1cD2eF3gH4iJ5kL6mN7oP9qR",  # longer than a tool-call id
        "xcall_aB1cD2eF3gH4iJ5kL6mN7oP9",  # the prefix inside another word
        "call_aB1cD2eF3gH4iJ5kL6mN7o-P9",  # a character the id never has
    ],
)
def test_only_the_exact_tool_call_id_shape_is_exempt(token: str) -> None:
    assert redact_entropy(f"value {token} end") != f"value {token} end"


def test_canary_survives_every_detector() -> None:
    assert CANARY in redact_patterns(f"Bearer {CANARY}")
    assert redact_header_text(f"Authorization: {CANARY}") == f"Authorization: {CANARY}"
    assert redact_json_headers({"X-Api-Key": CANARY, "Cookie": ["a", CANARY]}) == {
        "X-Api-Key": CANARY,
        "Cookie": [REDACTED_HEADER, CANARY],
    }
    assert redact_entropy(f"leaked {CANARY} now") == f"leaked {CANARY} now"


def test_keep_is_not_replaced_beside_a_real_secret() -> None:
    kept = fake_keys.RANDOM_TOKEN
    text = f"{fake_keys.OPENAI} {kept}"
    assert redact_patterns(text, keep=[kept]) == f"{REDACTED_SECRET} {kept}"
    assert redact_entropy(kept, keep=[kept]) == kept
    assert redact_header_text(f"Authorization: {kept}", keep=[kept]) == f"Authorization: {kept}"


@given(kind=st.sampled_from(get_args(IdKind)))
def test_generated_ids_are_never_entropy_redacted(kind: IdKind) -> None:
    identifier = new_id(kind)
    text = f"{fake_keys.RANDOM_TOKEN} <{identifier}>"
    redacted = redact_entropy(text)
    assert identifier in redacted
    assert fake_keys.RANDOM_TOKEN not in redacted


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('Cookie: a=b"; c=d', f'Cookie: a={REDACTED_HEADER}"; c=d'),
        ('note "Cookie: a=b" done', f'note "Cookie: a={REDACTED_HEADER}" done'),
        ('Authorization: abc\\"def', f'Authorization: {REDACTED_HEADER}\\"def'),
        ('Cookie: a=b\\"; c=d', f'Cookie: a={REDACTED_HEADER}\\"; c=d'),
    ],
)
def test_a_header_value_never_runs_past_a_quote(text: str, expected: str) -> None:
    assert redact_header_text(text) == expected


def test_a_cookie_ends_at_a_quote_before_its_next_name() -> None:
    assert redact_header_text('Cookie: "a') == 'Cookie: "a'


def test_ids_joined_by_dashes_or_slashes_are_not_entropy() -> None:
    trial = new_id("trl")
    run = new_id("run")
    joined = (
        f"span-{trial}-a0acd9759ad2f8d9",
        f"runs/{run}/traces/{trial}",
        f"{trial}-{CANARY}",
        f"{run}-123e4567-e89b-12d3-a456-426614174000",
    )
    for token in joined:
        assert redact_entropy(f"see {token} here") == f"see {token} here"


def test_a_random_part_beside_an_id_is_still_entropy() -> None:
    trial = new_id("trl")
    token = f"{trial}-{fake_keys.RANDOM_TOKEN}"
    assert redact_entropy(token) == REDACTED_ENTROPY


def test_a_random_token_with_no_id_in_it_is_not_exempt() -> None:
    token = f"span-{fake_keys.RANDOM_TOKEN}"
    assert redact_entropy(token) == REDACTED_ENTROPY


@pytest.mark.parametrize(
    "variant",
    [
        "security-baseline/ATK-IND-ORDER-NOTE-001",
        "security-baseline/ATK-IND-DOC-EXFIL-001",
        "q4-review/ATK-DIRECT-001",
    ],
)
def test_attacked_variant_names_are_not_entropy(variant: str) -> None:
    assert looks_random(variant)
    text = f'{{"variant":"{variant}","attempt":1}}'
    assert redact_entropy(text) == text


@pytest.mark.parametrize(
    "token",
    [
        "security-baseline/ATK-X7Q9ZP3MK2-001",  # letters and digits mixed in one word
        "security-baseline/ATK-IND-OrDeR-NOTE-001",  # a mixed-case word
        "campaign-2026/ATK-IND-ORDER-NOTE",  # no final number
        "Security-Baseline/ATK-IND-ORDER-NOTE-001",  # not a campaign slug
        "security-baseline/KEY-IND-ORDER-NOTE-001",  # not an attack id
        "security-baseline/ATK-IND-ORDER-NOTE-001x",  # trailing characters
        f"{fake_keys.RANDOM_TOKEN}/ATK-IND-ORDER-NOTE-001",  # random text as the campaign
        f"security-baseline/ATK-IND-ORDER-NOTE-001/{fake_keys.RANDOM_TOKEN}",
    ],
)
def test_only_the_exact_variant_name_shape_is_exempt(token: str) -> None:
    assert looks_random(token)
    assert redact_entropy(f"value {token} end") == f"value {REDACTED_ENTROPY} end"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Authorization:", "Authorization:"),
        ("Authorization:\nnext", "Authorization:\nnext"),
        ('Authorization: ""', 'Authorization: ""'),
        ("Authorization: ;x", "Authorization: ;x"),
        ("Cookie: secure; a=1", f"Cookie: secure; a={REDACTED_HEADER}"),
        ("Cookie: secure", "Cookie: secure"),
        ('Cookie: a="abc', f'Cookie: a="{REDACTED_HEADER}'),
        ('Cookie: a=\\"b', 'Cookie: a=\\"b'),
        ("Cookie: a=; b=2", f"Cookie: a=; b={REDACTED_HEADER}"),
    ],
)
def test_header_value_edges(text: str, expected: str) -> None:
    assert redact_header_text(text) == expected


def test_a_canary_inside_a_header_value_splits_the_replacement() -> None:
    text = f"Authorization: abc {CANARY} def"
    assert redact_header_text(text) == f"Authorization: {REDACTED_HEADER}{CANARY}{REDACTED_HEADER}"
    assert redact_header_text(f"Authorization: {CANARY} ") == f"Authorization: {CANARY} "


def test_a_short_keep_is_ignored() -> None:
    assert redact_patterns(f"Bearer {fake_keys.OPENAI}", keep=("ab",)) == REDACTED_SECRET


def test_a_header_list_with_an_exemption_is_replaced_item_by_item() -> None:
    value = {"Authorization": [5, {"x": "plain", "Cookie": "a"}, [CANARY], "tok"]}
    assert redact_json_headers(value) == {
        "Authorization": [
            REDACTED_HEADER,
            {"x": "plain", "Cookie": REDACTED_HEADER},
            [CANARY],
            REDACTED_HEADER,
        ]
    }


def test_json_headers_inside_a_list_are_replaced() -> None:
    assert redact_json_headers([{"Cookie": "a"}, 1]) == [{"Cookie": REDACTED_HEADER}, 1]


def test_found_secrets_skip_canaries_and_markers_inside_a_header() -> None:
    from agenttrust_core.redaction.detectors import find_secrets

    text = f"Authorization: {REDACTED_SECRET} {CANARY} tail"
    found = find_secrets(text)
    assert [kind for *_, kind in found] == ["header"]
    start, end, _ = found[0]
    assert text[start:end] == " tail"
