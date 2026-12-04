"""RIO v7.6: independent custody of append-only revocation history.

Informational verification only. The externally pinned high-water checkpoint is
essential: signed local data alone cannot prove global revocation completeness.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _pub, _sig
from visitcard_v72_notary import _time
from visitcard_v74_trusted_time import _signed, _digest, REVOCATION_DOMAIN, REVOCATION_SCOPE
from visitcard_v75_freshness import verify_fresh_dual_source
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

EVENT_DOMAIN = b"PALACO-RIO-V76-REVOCATION-EVENT\x00"
CUSTODY_DOMAIN = b"PALACO-RIO-V76-INDEPENDENT-CUSTODY\x00"
EVENT_SCOPE = "RIO-VISITCARD-V7.6-REVOCATION-EVENT"
CUSTODY_SCOPE = "RIO-VISITCARD-V7.6-CUSTODY"
GENESIS = hashlib.sha256(b"PALACO-RIO-V76-REVOCATION-GENESIS").hexdigest()
MAX_EVENTS = 4096


def verify_revocation_custody(
    *,
    v75_parameters: Mapping[str, Any],
    revocation_events: list[dict],
    revocation_authority_id: str,
    revocation_authority_public_key: bytes,
    custody_receipts: list[dict],
    independent_custodians: Mapping[str, bytes],
    independently_pinned_sequence: int,
    independently_pinned_head_sha256: str,
    independently_pinned_custody_sha256: str,
) -> tuple[bool, str]:
    """Fail closed on rollback, omissions, conflicting keys and reused custody.

    A pair of independently trusted custodians must sign the exact terminal
    checkpoint. Revocation snapshot entries must match the full signed event
    ledger, with no gaps, duplicates, or missing tombstones. A trusted external
    sequence+head pin is mandatory and must not originate from this ledger.
    """
    try:
        if (not isinstance(v75_parameters, Mapping)
            or not isinstance(revocation_events, list)
            or len(revocation_events) > MAX_EVENTS
            or not isinstance(custody_receipts, list)
            or len(custody_receipts) != 2
            or not isinstance(independent_custodians, Mapping)
            or len(independent_custodians) != 2
            or type(independently_pinned_sequence) is not int
            or independently_pinned_sequence < 0
            or not _hex(independently_pinned_head_sha256)
            or not _hex(independently_pinned_custody_sha256)
            or not isinstance(revocation_authority_id, str)
            or not revocation_authority_id
            or not isinstance(revocation_authority_public_key, bytes)
            or len(revocation_authority_public_key) != 32):
            return False, "INVALID_CUSTODY_CONFIGURATION"
        keys = [revocation_authority_public_key, *independent_custodians.values()]
        names = [revocation_authority_id, *independent_custodians.keys()]
        if (len(set(keys)) != 3 or len(set(names)) != 3
            or any(not isinstance(n, str) or not n or len(n) > 128 for n in names)
            or any(not isinstance(k, bytes) or len(k) != 32 for k in keys)):
            return False, "CUSTODY_KEY_OR_ID_REUSE"
        # Separate custody keys from all previously pinned v7.5 trust roots.
        old_keys = [v75_parameters.get(name) for name in (
            "primary_tsa_public_key", "secondary_tsa_public_key",
            "revocation_public_key")]
        old_keys += list(v75_parameters.get("initial_keys", {}).values())
        old_keys += list(v75_parameters.get("governor_keys", {}).values())
        old_keys += list(v75_parameters.get("witnesses", {}).values())
        old_ids = [v75_parameters.get(name) for name in (
            "primary_tsa_id", "secondary_tsa_id", "revocation_id")]
        old_ids += list(v75_parameters.get("initial_ids", ()))
        old_ids += list(v75_parameters.get("governor_ids", ()))
        old_ids += list(v75_parameters.get("witnesses", {}).keys())
        if (any(k in old_keys for k in independent_custodians.values())
            or any(n in old_ids for n in independent_custodians.keys())
            or revocation_authority_public_key != v75_parameters.get("revocation_public_key")
            or revocation_authority_id != v75_parameters.get("revocation_id")):
            return False, "UNTRUSTED_CUSTODY_ROOTS"

        ok, reason = verify_fresh_dual_source(**v75_parameters)
        if not ok:
            return False, "V75_" + reason
        snapshot = v75_parameters["revocation_snapshot"]
        rev = _signed(snapshot,
            public_key=revocation_authority_public_key,
            signer_id=revocation_authority_id, domain=REVOCATION_DOMAIN,
            scope=REVOCATION_SCOPE,
            fields={"version", "scope", "signer_id", "snapshot_at", "revoked"})
        snapshot_at = _time(rev["snapshot_at"])
        head = GENESIS
        revoked = {}
        for seq, event in enumerate(revocation_events, 1):
            p = _signed(event, public_key=revocation_authority_public_key,
                signer_id=revocation_authority_id, domain=EVENT_DOMAIN,
                scope=EVENT_SCOPE,
                fields={"version", "scope", "signer_id", "sequence",
                        "previous_sha256", "public_key", "revoked_at"})
            if (type(p["sequence"]) is not int or p["sequence"] != seq
                or p["previous_sha256"] != head):
                return False, "REVOCATION_SEQUENCE_ROLLBACK"
            key = _pub(p["public_key"])
            effective = _time(p["revoked_at"])
            if key in revoked or effective > snapshot_at:
                return False, "DUPLICATE_OR_FUTURE_REVOCATION"
            revoked[key] = effective
            head = _digest({"version":1,"sequence":seq,
                            "previous_sha256":head,
                            "event_sha256":_digest(event),"go13":"HOLD"})
        if (len(revocation_events), head) != (
            independently_pinned_sequence, independently_pinned_head_sha256):
            return False, "INDEPENDENT_HIGH_WATER_MISMATCH"
        snapshot_entries = rev["revoked"]
        if not isinstance(snapshot_entries, list) or len(snapshot_entries) != len(revoked):
            return False, "REVOCATION_SNAPSHOT_INCOMPLETE"
        observed = {}
        for item in snapshot_entries:
            if not isinstance(item, dict) or set(item) != {"public_key","revoked_at"}:
                return False, "REVOCATION_SNAPSHOT_MALFORMED"
            key = _pub(item["public_key"])
            when = _time(item["revoked_at"])
            if key in observed:
                return False, "DUPLICATE_SNAPSHOT_REVOCATION"
            observed[key] = when
        if observed != revoked:
            return False, "REVOCATION_SNAPSHOT_DIVERGENCE"

        subject = _digest({"version":1,"sequence":len(revocation_events),
                           "head_sha256":head,
                           "snapshot_sha256":_digest(snapshot),
                           "go13":"HOLD"})
        if _digest(custody_receipts) != independently_pinned_custody_sha256:
            return False, "CUSTODY_RECEIPTS_PIN_MISMATCH"
        seen = set()
        for receipt in custody_receipts:
            if not isinstance(receipt, dict) or not isinstance(receipt.get("payload"), dict):
                return False, "INVALID_CUSTODY_RECEIPT"
            signer = receipt["payload"].get("signer_id")
            if signer not in independent_custodians or signer in seen:
                return False, "UNTRUSTED_OR_DUPLICATE_CUSTODIAN"
            p = _signed(receipt, public_key=independent_custodians[signer],
                signer_id=signer, domain=CUSTODY_DOMAIN, scope=CUSTODY_SCOPE,
                fields={"version", "scope", "signer_id", "subject_sha256",
                        "sequence", "head_sha256", "observed_at"})
            issued = _time(p["observed_at"])
            if (p["subject_sha256"] != subject or
                type(p["sequence"]) is not int or
                p["sequence"] != len(revocation_events) or
                p["head_sha256"] != head or
                issued < snapshot_at or
                (v75_parameters["trusted_now"] - issued).total_seconds() > 300 or
                (issued - v75_parameters["trusted_now"]).total_seconds() > 60):
                return False, "CUSTODY_RECENCY_OR_BINDING_INVALID"
            seen.add(signer)
        return True, "VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError,
            InvalidSignature):
        return False, "INVALID_REVOCATION_CUSTODY_EVIDENCE"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
