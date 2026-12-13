"""RIO v8.7 transport witness succession and independent event-history pin.

A read-only Ed25519 verifier that chains bilateral witness rotations to a
separately pinned historical head. It rechecks v8.6 delivery under the latest
witness identity only. Key transitions never authorize release or replay.
GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import hashlib
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_v86_delivery_timing import verify_independent_delivery_timing
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN = b"PALACO-RIO-V87-TRANSPORT-WITNESS-SUCCESSION\x00"
SCOPE = "RIO-VISITCARD-V8.7-TRANSPORT-SUCCESSION"
GENESIS = hashlib.sha256(b"PALACO-RIO-V87-SUCCESSION-GENESIS").hexdigest()
MAX_TRANSITIONS = 4096
MAX_EVIDENCE_BYTES = 16384
FIELDS = {
    "version", "scope", "sequence", "previous_sha256",
    "old_witness_id", "old_public_key_hex", "new_witness_id",
    "new_public_key_hex", "go13",
}


def _verify_transition(
    item: Any, *, sequence: int, previous: str,
    old_id: str, old_key: bytes, used_ids: set[str], used_keys: set[bytes],
) -> tuple[str, bytes]:
    if (not isinstance(item, dict)
        or set(item) != {"payload", "old_signature", "new_signature"}
        or not isinstance(item["payload"],dict)
        or set(item["payload"]) != FIELDS
        or len(_canonical(item)) > MAX_EVIDENCE_BYTES):
        raise ValueError("invalid succession entry")
    p = item["payload"]
    new_id, new_hex = p["new_witness_id"], p["new_public_key_hex"]
    if (type(p["version"]) is not int or p["version"] != 1
        or p["scope"] != SCOPE or p["go13"] != "HOLD"
        or type(p["sequence"]) is not int or p["sequence"] != sequence
        or p["previous_sha256"] != previous
        or p["old_witness_id"] != old_id
        or p["old_public_key_hex"] != old_key.hex()
        or not isinstance(new_id,str) or not 1 <= len(new_id) <= 128
        or new_id in used_ids
        or not isinstance(new_hex,str) or len(new_hex) != 64
        or not _hex(new_hex) or new_hex != new_hex.lower()):
        raise ValueError("invalid witness transition")
    new_key = bytes.fromhex(new_hex)
    if new_key in used_keys:
        raise ValueError("witness key reused or rollback")
    data = _canonical(p)
    Ed25519PublicKey.from_public_bytes(old_key).verify(
        _sig(item["old_signature"]),
        DOMAIN + old_id.encode() + b"\x00" + data)
    Ed25519PublicKey.from_public_bytes(new_key).verify(
        _sig(item["new_signature"]),
        DOMAIN + new_id.encode() + b"\x00" + data)
    return new_id, new_key


def verify_transport_witness_succession(*,
    v86_parameters: Mapping[str,Any],
    independently_pinned_initial_witness_id: str,
    independently_pinned_initial_public_key: bytes,
    succession_events: list[dict],
    independently_pinned_sequence: int,
    independently_pinned_head_sha256: str,
    independently_pinned_history_sha256: str,
) -> tuple[bool,str]:
    """Accept an entire double-signed, externally anchored witness history."""
    try:
        if (not isinstance(v86_parameters,Mapping)
            or not isinstance(independently_pinned_initial_witness_id,str)
            or not 1 <= len(independently_pinned_initial_witness_id) <= 128
            or not isinstance(independently_pinned_initial_public_key,bytes)
            or len(independently_pinned_initial_public_key) != 32
            or not isinstance(succession_events,list)
            or type(independently_pinned_sequence) is not int
            or not 0 <= independently_pinned_sequence <= MAX_TRANSITIONS
            or len(succession_events) != independently_pinned_sequence
            or not _hex(independently_pinned_head_sha256)
            or not _hex(independently_pinned_history_sha256)):
            return False, "INVALID_SUCCESSION_CONFIGURATION"
        if _digest(succession_events) != independently_pinned_history_sha256:
            return False, "SUCCESSION_INDEPENDENT_HISTORY_PIN_MISMATCH"

        v85 = v86_parameters["v85_parameters"]
        v82 = v85["v82_parameters"]
        other_ids = set(v82["recipient_keys"]) | set(v82["sender_keys"]) | {
            v85["issuer_id"]}
        other_keys = (
            list(v82["recipient_keys"].values())
            + list(v82["sender_keys"].values())
            + [v85["issuer_public_key"]]
        )
        if (independently_pinned_initial_witness_id in other_ids
            or independently_pinned_initial_public_key in other_keys):
            return False, "INITIAL_WITNESS_NOT_INDEPENDENT"
        used_ids = set(other_ids) | {independently_pinned_initial_witness_id}
        used_keys = set(other_keys) | {independently_pinned_initial_public_key}
        previous = GENESIS
        active_id = independently_pinned_initial_witness_id
        active_key = independently_pinned_initial_public_key
        for seq, event in enumerate(succession_events,1):
            active_id, active_key = _verify_transition(
                event,sequence=seq,previous=previous,old_id=active_id,
                old_key=active_key,used_ids=used_ids,used_keys=used_keys)
            used_ids.add(active_id)
            used_keys.add(active_key)
            previous = _digest({
                "version":1,"sequence":seq,
                "previous_sha256":previous,
                "transition_sha256":_digest(event),"go13":"HOLD"})
        if previous != independently_pinned_head_sha256:
            return False, "SUCCESSION_ROLLBACK_OR_SPLIT_VIEW"
        if (v86_parameters["transport_witness_id"] != active_id
            or v86_parameters["transport_witness_public_key"] != active_key):
            return False, "TRANSPORT_WITNESS_NOT_LATEST_SUCCESSOR"
        ok, reason = verify_independent_delivery_timing(**v86_parameters)
        if not ok:
            return False, "V86_" + reason
        return True,"VERIFIED_SUCCESSION_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature):
        return False,"UNTRUSTED_OR_INVALID_WITNESS_SUCCESSION"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
