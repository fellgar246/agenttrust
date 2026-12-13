"""Gate signatures cover the saved JSON without introducing model defaults."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime

import pytest

from agenttrust_core.config.hashing import canonical_bytes
from agenttrust_core.errors import CorruptRecordError
from agenttrust_core.gates.signing import DecisionSigner, DecisionSigningError, SignatureResult
from agenttrust_core.models.domain import GateDecision
from agenttrust_core.models.enums import GateResult
from agenttrust_core.models.ids import new_id

_KEY = "test-key-for-decision-authentication"
_OTHER_KEY = "a-different-test-key-for-authentication"


@pytest.fixture
def decision() -> GateDecision:
    return GateDecision(
        id=new_id("gdc"),
        gate_id="release",
        gate_version="sha256:" + "a" * 64,
        run_id=new_id("run"),
        result=GateResult.PASS,
        blocked=False,
        decision_mode="interval",
        confidence=0.95,
        inputs_digest="sha256:" + "b" * 64,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


def test_signature_is_deterministic_and_covers_the_canonical_payload(
    decision: GateDecision,
) -> None:
    signer = DecisionSigner(_KEY)
    signed = signer.sign(decision)
    assert signed == signer.sign(decision)
    assert signed.inputs_digest == decision.inputs_digest
    assert decision.signature is None
    assert signed.signature == _reference_signature(
        decision.model_dump(mode="json", exclude={"signature"})
    )
    rendered = json.dumps(signed.model_dump(mode="json"), sort_keys=True, indent=4).encode()
    assert signer.verify(rendered, decision_id=decision.id) is SignatureResult.VERIFIED
    assert (
        DecisionSigner(_OTHER_KEY).verify(rendered, decision_id=decision.id)
        is SignatureResult.WRONG_KEY
    )


@pytest.mark.parametrize(
    ("field", "changed"),
    [
        ("inputs_digest", "sha256:" + "c" * 64),
        ("warnings", ["updated"]),
        ("created_at", "2026-01-02T00:00:00Z"),
        ("extension_run_id", "run_00000000000000000000000000"),
        ("quarantine_exclusions", [{"suite": "smoke", "case_id": "flaky"}]),
    ],
)
def test_valid_edits_to_signed_fields_are_detected(
    decision: GateDecision, field: str, changed: object
) -> None:
    signer = DecisionSigner(_KEY)
    saved = signer.sign(decision).model_dump(mode="json")
    saved[field] = changed
    assert (
        signer.verify(json.dumps(saved).encode(), decision_id=decision.id)
        is SignatureResult.INVALID
    )


def test_an_old_signed_decision_keeps_verifying_after_a_default_is_added(
    decision: GateDecision,
) -> None:
    signer = DecisionSigner(_KEY)
    older_payload = decision.model_dump(mode="json", exclude={"signature", "quarantine_exclusions"})
    older_payload["signature"] = _reference_signature(older_payload)
    saved = json.dumps(older_payload).encode()
    assert "quarantine_exclusions" not in older_payload
    loaded = GateDecision.model_validate_json(saved)
    assert loaded.quarantine_exclusions == ()
    assert signer.verify(saved, decision_id=decision.id) is SignatureResult.VERIFIED
    assert (
        signer.verify(loaded.model_dump_json().encode(), decision_id=decision.id)
        is SignatureResult.INVALID
    )


def test_malformed_signature_and_duplicate_json_keys(decision: GateDecision) -> None:
    signer = DecisionSigner(_KEY)
    unsigned = decision.model_dump(mode="json")
    assert (
        signer.verify(json.dumps(unsigned).encode(), decision_id=decision.id)
        is SignatureResult.UNSIGNED
    )
    unsigned["signature"] = "unsupported:signature"
    assert (
        signer.verify(json.dumps(unsigned).encode(), decision_id=decision.id)
        is SignatureResult.INVALID
    )
    duplicate = decision.model_dump_json().replace(
        '"blocked":false', '"blocked":true,"blocked":false'
    )
    with pytest.raises(CorruptRecordError, match="invalid stored gate decision"):
        signer.verify(duplicate.encode(), decision_id=decision.id)
    with pytest.raises(CorruptRecordError, match="invalid stored gate decision"):
        signer.verify(signer.sign(decision).model_dump_json().encode(), decision_id=new_id("gdc"))


def test_key_length_is_measured_in_utf8_bytes() -> None:
    DecisionSigner("ø" * 16)
    with pytest.raises(ValueError, match="32 UTF-8 bytes"):
        DecisionSigner("ø" * 15)


def test_signing_refuses_noncanonical_data_and_a_leaked_key(decision: GateDecision) -> None:
    signer = DecisionSigner(_KEY)
    with pytest.raises(DecisionSigningError, match="not canonical"):
        signer.sign(decision.model_copy(update={"extra_trials": 2**60}))
    with pytest.raises(DecisionSigningError, match="contains the signing key"):
        signer.sign(decision.model_copy(update={"warnings": (_KEY,)}))


def _reference_signature(payload: dict[str, object]) -> str:
    raw = _KEY.encode()
    identifier = hashlib.sha256(raw).hexdigest()[:16]
    mac = hmac.new(raw, canonical_bytes(payload), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{identifier}:{mac}"
