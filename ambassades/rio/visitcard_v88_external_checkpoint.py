"""RIO v8.8 externally witnessed checkpoint and transport-witness revocations.

Replay the entire v8.7 succession proof, verify two independent Ed25519
observers over one historical state, and reject transport evidence from a
witness revoked at or before its claimed dispatch. Read-only and HOLD.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v72_notary import _time
from visitcard_v74_trusted_time import _digest
from visitcard_v87_witness_succession import verify_transport_witness_succession
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN = b"PALACO-RIO-V88-EXTERNAL-CHECKPOINT\x00"
SCOPE = "RIO-VISITCARD-V8.8-EXTERNAL-CHECKPOINT"
CHECKPOINT_FIELDS = {
    "version", "scope", "signer_id", "succession_sequence",
    "succession_head_sha256", "succession_history_sha256",
    "delivery_sha256", "revocations_sha256", "observed_at", "go13",
}
REVOCATION_FIELDS = {
    "witness_id", "public_key_hex", "effective_at", "reason",
}
MAX_REVOKED = 4096
MAX_EVIDENCE_BYTES = 16384
MAX_FUTURE_SKEW = 30
MAX_CHECKPOINT_AGE = 300


def _signed(item: Any, *, public_key: bytes, signer_id: str) -> dict:
    if (not isinstance(item, dict) or set(item) != {"payload", "signature"}
        or not isinstance(item["payload"], dict)
        or set(item["payload"]) != CHECKPOINT_FIELDS
        or not isinstance(public_key, bytes) or len(public_key) != 32
        or len(_canonical(item)) > MAX_EVIDENCE_BYTES):
        raise ValueError("invalid checkpoint envelope")
    p = item["payload"]
    if (type(p["version"]) is not int or p["version"] != 1
        or p["scope"] != SCOPE or p["go13"] != "HOLD"
        or p["signer_id"] != signer_id):
        raise ValueError("checkpoint subject mismatch")
    Ed25519PublicKey.from_public_bytes(public_key).verify(
        _sig(item["signature"]),
        DOMAIN + signer_id.encode() + b"\x00" + _canonical(p))
    return p


def verify_external_transport_checkpoint(*,
    v87_parameters: Mapping[str, Any],
    independent_observers: Mapping[str, bytes],
    checkpoint_attestations: list[dict],
    historical_revocations: list[dict],
    independently_pinned_revocations_sha256: str,
    independently_pinned_checkpoint_sha256: str,
    trusted_now: datetime,
) -> tuple[bool, str]:
    """Fail closed: two observer signatures, anchored state, revocation time."""
    try:
        if (not isinstance(v87_parameters, Mapping)
            or not isinstance(independent_observers, Mapping)
            or len(independent_observers) != 2
            or not isinstance(checkpoint_attestations, list)
            or len(checkpoint_attestations) != 2
            or not isinstance(historical_revocations, list)
            or len(historical_revocations) > MAX_REVOKED
            or not isinstance(trusted_now, datetime)
            or trusted_now.tzinfo is None
            or not _hex(independently_pinned_revocations_sha256)
            or not _hex(independently_pinned_checkpoint_sha256)):
            return False, "INVALID_CHECKPOINT_CONFIGURATION"
        v86 = v87_parameters["v86_parameters"]
        v85 = v86["v85_parameters"]
        v82 = v85["v82_parameters"]
        names = set(v82["recipient_keys"]) | set(v82["sender_keys"]) | {
            v85["issuer_id"], v86["transport_witness_id"],
            v87_parameters["independently_pinned_initial_witness_id"]}
        keys = set(v82["recipient_keys"].values()) | set(
            v82["sender_keys"].values()) | {
            v85["issuer_public_key"], v86["transport_witness_public_key"],
            v87_parameters["independently_pinned_initial_public_key"]}
        ids = list(independent_observers)
        observer_keys = list(independent_observers.values())
        if (len(set(ids)) != 2 or len(set(observer_keys)) != 2
            or any(not isinstance(n, str) or not 1 <= len(n) <= 128 or
                   n in names for n in ids)
            or any(not isinstance(k, bytes) or len(k) != 32 or k in keys
                   for k in observer_keys)):
            return False, "EXTERNAL_OBSERVER_ROOT_NOT_INDEPENDENT"

        ok, reason = verify_transport_witness_succession(**v87_parameters)
        if not ok:
            return False, "V87_" + reason
        if _digest(historical_revocations) != independently_pinned_revocations_sha256:
            return False, "REVOCATION_HISTORY_PIN_MISMATCH"

        known = {
            (v87_parameters["independently_pinned_initial_witness_id"],
             v87_parameters["independently_pinned_initial_public_key"].hex())
        }
        for item in v87_parameters["succession_events"]:
            p = item["payload"]
            known.add((p["new_witness_id"], p["new_public_key_hex"]))
        revoked = set()
        for item in historical_revocations:
            if not isinstance(item, dict) or set(item) != REVOCATION_FIELDS:
                return False, "REVOCATION_RECORD_INVALID"
            ident, key = item["witness_id"], item["public_key_hex"]
            if ((ident, key) not in known or (ident, key) in revoked
                or not isinstance(item["reason"], str)
                or not 1 <= len(item["reason"]) <= 256):
                return False, "REVOCATION_IDENTITY_OR_REPLAY_INVALID"
            moment = _time(item["effective_at"])
            if (moment - trusted_now).total_seconds() > MAX_FUTURE_SKEW:
                return False, "REVOCATION_FUTURE_TIME_INVALID"
            revoked.add((ident,key))

        dispatched = _time(v86["dispatch_evidence"]["payload"]["observed_at"])
        current = (v86["transport_witness_id"],
                   v86["transport_witness_public_key"].hex())
        for item in historical_revocations:
            if (item["witness_id"], item["public_key_hex"]) == current:
                if _time(item["effective_at"]) <= dispatched:
                    return False, "TRANSPORT_WITNESS_REVOKED_AT_DISPATCH"
        # Earlier keys cannot be reactivated after succession. Any transition
        # signed AFTER its old-key revocation is untrusted; without a certified
        # transition timestamp this cannot yet be established independently.
        canonical_subject = {
            "succession_sequence":v87_parameters["independently_pinned_sequence"],
            "succession_head_sha256":
                v87_parameters["independently_pinned_head_sha256"],
            "succession_history_sha256":
                v87_parameters["independently_pinned_history_sha256"],
            "delivery_sha256":
                v86["independently_pinned_delivery_sha256"],
            "revocations_sha256":independently_pinned_revocations_sha256,
        }
        if _digest({
            "checkpoint_attestations":checkpoint_attestations,
            "revocations_sha256":independently_pinned_revocations_sha256,
            "go13":"HOLD",
        }) != independently_pinned_checkpoint_sha256:
            return False, "EXTERNAL_CHECKPOINT_PIN_MISMATCH"
        witnessed = set()
        for attestation in checkpoint_attestations:
            if (not isinstance(attestation, dict)
                or not isinstance(attestation.get("payload"),dict)):
                return False, "CHECKPOINT_ATTESTATION_MALFORMED"
            signer=attestation["payload"].get("signer_id")
            if signer not in independent_observers or signer in witnessed:
                return False, "CHECKPOINT_WITNESS_QUORUM_INVALID"
            p = _signed(attestation,
                        public_key=independent_observers[signer], signer_id=signer)
            if (type(p["succession_sequence"]) is not int
                or any(p.get(field) != value
                       for field,value in canonical_subject.items())):
                return False, "CHECKPOINT_STATE_DIVERGENCE"
            observed=_time(p["observed_at"])
            if ((observed-trusted_now).total_seconds() > MAX_FUTURE_SKEW
                or (trusted_now-observed).total_seconds() > MAX_CHECKPOINT_AGE
                or observed < dispatched):
                return False, "CHECKPOINT_TIME_INVALID"
            witnessed.add(signer)
        if witnessed != set(independent_observers):
            return False, "CHECKPOINT_WITNESS_QUORUM_INCOMPLETE"
        return True,"VERIFIED_CHECKPOINT_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature):
        return False,"UNTRUSTED_OR_INVALID_EXTERNAL_CHECKPOINT"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
