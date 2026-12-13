"""Authenticate a stored gate decision with HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from enum import StrEnum
from typing import Any

from agenttrust_core.config.hashing import canonical_bytes
from agenttrust_core.errors import CorruptRecordError
from agenttrust_core.models.domain import GateDecision
from agenttrust_core.redaction.values import Redactor

_SIGNATURE = re.compile(r"hmac-sha256:([0-9a-f]{16}):([0-9a-f]{64})")


class DecisionSigningError(ValueError):
    """The decision cannot be signed or would expose the signing key."""


class SignatureResult(StrEnum):
    VERIFIED = "verified"
    UNSIGNED = "unsigned"
    INVALID = "invalid"
    WRONG_KEY = "wrong_key"


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON object key")
    return obj


class DecisionSigner:
    """Use a UTF-8 key of at least 32 bytes. The key is kept out of representations."""

    def __init__(self, value: str) -> None:
        self._key = value.encode("utf-8")
        if len(self._key) < 32:
            raise ValueError("the signing key must be at least 32 UTF-8 bytes")
        self._key_id = hashlib.sha256(self._key).hexdigest()[:16]
        self._redactor = Redactor((value,))

    def _mac(self, payload: dict[str, Any]) -> str:
        return hmac.digest(self._key, canonical_bytes(payload), "sha256").hex()

    def reject_secret(self, content: str) -> None:
        """Refuse content that carries the signing key, including common encodings."""
        if self._redactor.find(content):
            raise DecisionSigningError("content contains the signing key")

    def sign(self, decision: GateDecision) -> GateDecision:
        """Sign the JSON fields the store writes, excluding the signature itself."""
        unsigned = decision.model_dump_json(exclude={"signature"})
        self.reject_secret(unsigned)
        try:
            digest = self._mac(json.loads(unsigned))
        except ValueError:
            raise DecisionSigningError("decision is not canonical JSON") from None
        return decision.model_copy(update={"signature": f"hmac-sha256:{self._key_id}:{digest}"})

    def verify(self, data: bytes, *, decision_id: str) -> SignatureResult:
        """Verify the stored JSON before applying any model defaults to the signed fields."""
        try:
            payload: dict[str, Any] = json.loads(
                data.decode("utf-8"), object_pairs_hook=_unique_object
            )
            if GateDecision.model_validate_json(data).id != decision_id:
                raise ValueError("stored decision id differs from the requested id")
            signature = payload.pop("signature", None)
            digest = self._mac(payload)
        except (ValueError, RecursionError):
            raise CorruptRecordError("invalid stored gate decision") from None
        if signature is None:
            return SignatureResult.UNSIGNED
        match = _SIGNATURE.fullmatch(signature)
        if match is None:
            return SignatureResult.INVALID
        key_id, recorded_digest = match.groups()
        if key_id != self._key_id:
            return SignatureResult.WRONG_KEY
        if hmac.compare_digest(recorded_digest, digest):
            return SignatureResult.VERIFIED
        return SignatureResult.INVALID
