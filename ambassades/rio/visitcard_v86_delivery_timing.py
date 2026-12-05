"""RIO v8.6 independent transport witness and timed challenge delivery proofs.

Read-only verification of separately signed send and receive observations.
A witness signature supports accountable timestamp assertions, NOT physical
delivery or guaranteed independent observation. All proof accepts remain
informational. GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature

from visitcard_v72_notary import _time
from visitcard_v74_trusted_time import _digest
from visitcard_v85_timed_issuance import (
    verify_timed_retention_challenge, _verify_signed,
)
from visitcard_release_review import _hex

DOMAIN = b"PALACO-RIO-V86-INDEPENDENT-DELIVERY\x00"
SCOPE = "RIO-VISITCARD-V8.6-INDEPENDENT-DELIVERY"
MAX_CLOCK_SKEW_SECONDS = 30
MAX_DELIVERY_SECONDS = 300
MAX_EVIDENCE_BYTES = 16384
FIELDS = {
    "version", "scope", "signer_id", "delivery_id", "phase",
    "challenge_nonce", "issuance_sha256", "response_sha256",
    "recipient_id", "observed_at", "go13",
}


def verify_independent_delivery_timing(*,
    v85_parameters: Mapping[str, Any],
    transport_witness_id: str,
    transport_witness_public_key: bytes,
    dispatch_evidence: dict,
    response_delivery_evidence: list[dict],
    independently_pinned_delivery_sha256: str,
) -> tuple[bool, str]:
    """Fail closed on false ordering, transport-key reuse and mismatched proofs."""
    try:
        if (not isinstance(v85_parameters, Mapping)
            or not isinstance(transport_witness_id, str)
            or not 1 <= len(transport_witness_id) <= 128
            or not isinstance(transport_witness_public_key, bytes)
            or len(transport_witness_public_key) != 32
            or not isinstance(dispatch_evidence, dict)
            or not isinstance(response_delivery_evidence, list)
            or len(response_delivery_evidence) != 2
            or not _hex(independently_pinned_delivery_sha256)):
            return False, "INVALID_DELIVERY_CONFIGURATION"

        v82 = v85_parameters["v82_parameters"]
        recipients = v82["recipient_keys"]
        sender_keys = v82["sender_keys"]
        issuer_id = v85_parameters["issuer_id"]
        issuer_key = v85_parameters["issuer_public_key"]
        if (not isinstance(recipients, Mapping) or len(recipients) != 2
            or not isinstance(sender_keys, Mapping)
            or transport_witness_id in recipients
            or transport_witness_id in sender_keys
            or transport_witness_id == issuer_id
            or transport_witness_public_key in recipients.values()
            or transport_witness_public_key in sender_keys.values()
            or transport_witness_public_key == issuer_key):
            return False, "TRANSPORT_WITNESS_NOT_INDEPENDENT"

        verified, reason = verify_timed_retention_challenge(**v85_parameters)
        if not verified:
            return False, "V85_" + reason

        evidence = {
            "dispatch_evidence": dispatch_evidence,
            "response_delivery_evidence": response_delivery_evidence,
            "go13": "HOLD",
        }
        if _digest(evidence) != independently_pinned_delivery_sha256:
            return False, "INDEPENDENT_DELIVERY_PIN_MISMATCH"
        if len(str(evidence).encode()) > MAX_EVIDENCE_BYTES:
            return False, "DELIVERY_EVIDENCE_OVERSIZED"

        issued = v85_parameters["issued_challenge"]
        issuance = issued["payload"]
        start, end = _time(issuance["issued_at"]), _time(issuance["expires_at"])
        trusted_now = v85_parameters["trusted_now"]
        if not isinstance(trusted_now, datetime) or trusted_now.tzinfo is None:
            return False, "TRUSTED_CLOCK_INVALID"

        challenge = v85_parameters["challenge_evidence"]["challenge"]
        nonce = challenge["nonce"]
        signed_responses = v85_parameters["timed_responses"]
        expected = {p["payload"]["signer_id"]: p for p in signed_responses}
        if len(expected) != 2 or set(expected) != set(recipients):
            return False, "INVALID_TIMED_RECIPIENT_ROSTER"

        dispatch = _verify_signed(
            dispatch_evidence, public_key=transport_witness_public_key,
            signer_id=transport_witness_id, domain=DOMAIN,
            fields=FIELDS, scope=SCOPE)
        if (dispatch["signer_id"] != transport_witness_id
            or dispatch["phase"] != "DISPATCH"
            or dispatch["recipient_id"] is not None
            or dispatch["response_sha256"] is not None
            or dispatch["challenge_nonce"] != nonce
            or dispatch["issuance_sha256"] != _digest(issued)
            or not isinstance(dispatch["delivery_id"], str)
            or not 1 <= len(dispatch["delivery_id"]) <= 128):
            return False, "DISPATCH_SUBJECT_MISMATCH"
        sent = _time(dispatch["observed_at"])
        if (sent < start or sent > end
            or (sent - trusted_now).total_seconds() > MAX_CLOCK_SKEW_SECONDS):
            return False, "DISPATCH_OUTSIDE_WINDOW"

        encountered = set()
        for event in response_delivery_evidence:
            observed = _verify_signed(
                event, public_key=transport_witness_public_key,
                signer_id=transport_witness_id, domain=DOMAIN,
                fields=FIELDS, scope=SCOPE)
            name = observed["recipient_id"]
            if name not in expected or name in encountered:
                return False, "DUPLICATE_OR_UNKNOWN_DELIVERY_RECIPIENT"
            recipient_time = _time(expected[name]["payload"]["observed_at"])
            reception_time = _time(observed["observed_at"])
            if (observed["signer_id"] != transport_witness_id
                or observed["phase"] != "RECEIVED"
                or observed["delivery_id"] != dispatch["delivery_id"]
                or observed["challenge_nonce"] != nonce
                or observed["issuance_sha256"] != _digest(issued)
                or observed["response_sha256"] != _digest(expected[name])
                or not sent <= recipient_time <= reception_time <= end
                or (reception_time - sent).total_seconds() >
                    MAX_DELIVERY_SECONDS
                or (reception_time - trusted_now).total_seconds() >
                    MAX_CLOCK_SKEW_SECONDS):
                return False, "RECEPTION_ORDER_OR_BINDING_INVALID"
            encountered.add(name)
        if encountered != set(recipients):
            return False, "TRANSPORT_QUORUM_INCOMPLETE"
        return True, "VERIFIED_DELIVERY_INFORMATIONAL_GO13_HOLD"
    except (ValueError, KeyError, TypeError, AttributeError,
            OverflowError, InvalidSignature):
        return False, "UNTRUSTED_OR_INVALID_DELIVERY_EVIDENCE"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
