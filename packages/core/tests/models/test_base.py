"""ATModel behavior and the common field types."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from agenttrust_core.models import (
    ATModel,
    CaseId,
    CelExpr,
    Money,
    NonEmptyTuple,
    RelPath,
    Sha256Digest,
    Slug,
    UtcDatetime,
)

CANARY_VALUE = "sk-test-AT-CANARY-do-not-echo-0123456789"


class Sample(ATModel):
    name: Slug
    retries: int = 0


# ---------------------------------------------------------------- ATModel


def test_atmodel_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError) as exc_info:
        Sample.model_validate({"name": "ok", "retires": 3})
    errors = exc_info.value.errors()
    assert errors[0]["type"] == "extra_forbidden"
    assert errors[0]["loc"] == ("retires",)


def test_atmodel_is_immutable() -> None:
    sample = Sample(name="ok")
    with pytest.raises(ValidationError):
        sample.name = "changed"  # type: ignore[misc]


def test_atmodel_errors_never_echo_input_values() -> None:
    with pytest.raises(ValidationError) as exc_info:
        Sample.model_validate(
            {"name": CANARY_VALUE, "retries": CANARY_VALUE, "token": CANARY_VALUE}
        )
    err = exc_info.value
    assert len(err.errors()) == 3
    assert CANARY_VALUE not in str(err)
    assert CANARY_VALUE not in repr(err)
    assert CANARY_VALUE not in err.json(include_input=False)


def test_atmodel_validates_defaults() -> None:
    class BadDefault(ATModel):
        name: Slug = "Not A Slug"

    with pytest.raises(ValidationError):
        BadDefault()


# ---------------------------------------------------------------- string types


def _check(type_: Any, valid: list[Any], invalid: list[Any]) -> None:
    adapter: TypeAdapter[Any] = TypeAdapter(type_)
    for value in valid:
        adapter.validate_python(value)
    for value in invalid:
        with pytest.raises(ValidationError):
            adapter.validate_python(value)


def test_slug() -> None:
    _check(
        Slug,
        valid=["a", "support-agent", "v2", "0-starts-with-digit", "a" * 63],
        invalid=["", "Upper", "-leading-dash", "under_score", "dot.ted", "a" * 64, "spa ce"],
    )


def test_case_id() -> None:
    _check(
        CaseId,
        valid=["refund-001", "kb.search_012", "a", "a" * 128],
        invalid=["", "Refund", ".hidden", "_x", "a/b", "a" * 129],
    )


def test_sha256_digest() -> None:
    _check(
        Sha256Digest,
        valid=["sha256:" + "0" * 64, "sha256:" + "ab12" * 16],
        invalid=["0" * 64, "sha256:" + "A" * 64, "sha256:" + "0" * 63, "md5:" + "0" * 32],
    )


def test_cel_expr() -> None:
    _check(
        CelExpr,
        valid=["tool.name == 'issue_refund'", "x" * 4096],
        invalid=["", "x" * 4097],
    )


# ---------------------------------------------------------------- RelPath


@pytest.mark.parametrize(
    ("raw", "normalized"),
    [
        ("suites/functional.yaml", "suites/functional.yaml"),
        ("./suites/functional.yaml", "suites/functional.yaml"),
        ("suites//nested/./case.yaml", "suites/nested/case.yaml"),
        ("suites/a/../b.yaml", "suites/b.yaml"),
        ("fixtures/", "fixtures"),
        ("cafe\u0301.yaml", "caf\u00e9.yaml"),  # NFD → NFC
    ],
)
def test_relpath_normalizes(raw: str, normalized: str) -> None:
    assert TypeAdapter(RelPath).validate_python(raw) == normalized


@pytest.mark.parametrize(
    "raw",
    [
        "",
        ".",
        "/etc/passwd",
        "../secrets.env",
        "..",
        "suites/../../outside.yaml",
        "suites\\functional.yaml",
        "C:/Users/file.yaml",
        "c:file.yaml",
        "bad\x00name.yaml",
    ],
)
def test_relpath_rejects(raw: str) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(RelPath).validate_python(raw)


# ---------------------------------------------------------------- UtcDatetime


def test_naive_datetime_rejected() -> None:
    adapter = TypeAdapter(UtcDatetime)
    with pytest.raises(ValidationError):
        adapter.validate_python(datetime(2026, 11, 17, 10, 0))
    with pytest.raises(ValidationError):
        adapter.validate_python("2026-11-17T10:00:00")


@pytest.mark.parametrize(
    "value",
    [
        datetime(2026, 11, 17, 12, 0, tzinfo=timezone(timedelta(hours=2))),
        "2026-11-17T12:00:00+02:00",
        "2026-11-17T10:00:00Z",
    ],
)
def test_aware_datetime_normalized_to_utc_and_serialized_with_z(value: Any) -> None:
    adapter = TypeAdapter(UtcDatetime)
    parsed = adapter.validate_python(value)
    assert parsed == datetime(2026, 11, 17, 10, 0, tzinfo=UTC)
    assert parsed.utcoffset() == timedelta(0)
    assert adapter.dump_json(parsed) == b'"2026-11-17T10:00:00Z"'


# ---------------------------------------------------------------- Money


def test_money_is_decimal() -> None:
    adapter = TypeAdapter(Money)
    assert adapter.validate_python(0.1) == Decimal("0.1")
    assert type(adapter.validate_python(0.1)) is Decimal
    assert adapter.validate_json("0.000001") == Decimal("0.000001")
    assert adapter.validate_python("12.5") == Decimal("12.5")
    assert adapter.dump_json(Decimal("1.50")) == b'"1.50"'


@pytest.mark.parametrize("value", [-0.01, "0.0000001", "NaN", "Infinity", "1" * 15])
def test_money_rejects(value: Any) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(Money).validate_python(value)


def test_money_roundtrips_inside_a_model() -> None:
    class Cost(ATModel):
        usd: Money

    cost = Cost(usd=Decimal("0.004200"))
    assert Cost.model_validate_json(cost.model_dump_json()) == cost


# ---------------------------------------------------------------- NonEmptyTuple

NON_EMPTY: TypeAdapter[tuple[int, ...]] = TypeAdapter(NonEmptyTuple[int])


def test_non_empty_tuple_rejects_empty() -> None:
    with pytest.raises(ValidationError, match="at least one item"):
        NON_EMPTY.validate_python([])


def test_non_empty_tuple_reports_only_the_bad_item() -> None:
    with pytest.raises(ValidationError) as exc_info:
        NON_EMPTY.validate_python(["x"])
    assert [error["type"] for error in exc_info.value.errors()] == ["int_parsing"]


def test_non_empty_tuple_schema_requires_an_item() -> None:
    assert NON_EMPTY.json_schema()["minItems"] == 1
    assert NON_EMPTY.validate_python([1, 2]) == (1, 2)
