"""RIO v8.2 frozen fork archive snapshot and dual-recipient readback.

Only verifies evidence; it does not transmit files, enroll external services,
or authorize any release. GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import hashlib
import sqlite3
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_v80_fork_archive import (\n    inspect_fork_archive, _chain as _verify_archive_chain,\n)
from visitcard_v81_signed_handoff import (
    _archive_snapshot, _verify_bundle, inspect_handoff_register,
    MAX_SNAPSHOT_BYTES,
)
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

READBACK_DOMAIN = b"PALACO-RIO-V82-RECIPIENT-READBACK\x00"
READBACK_SCOPE = "RIO-VISITCARD-V8.2-RECIPIENT-READBACK"
MAX_RECEIPT_BYTES = 8192
RECEIPT_FIELDS = {
    "version", "scope", "signer_id", "transfer_id",
    "handoff_sha256", "snapshot_sha256", "snapshot_size",
    "source_sequence", "source_head_sha256", "go13",
}


def capture_frozen_snapshot(source: sqlite3.Connection, *,
    v79_parameters: Mapping[str, Any],
    pinned_sequence: int, pinned_head_sha256: str,
) -> tuple[bool, str, bytes | None]:
    """Acquire one SQLite read snapshot, verify its exact anchored contents.

    The caller must retain bytes and their independently stored pins.
    SQLite read transactions provide isolation only for that connection.
    """
    if (not isinstance(source, sqlite3.Connection) or source.in_transaction
        or type(pinned_sequence) is not int or pinned_sequence < 1
        or not _hex(pinned_head_sha256)):
        return False, "INVALID_SOURCE_SNAPSHOT_PIN", None
    status = inspect_fork_archive(
        source, v79_parameters=v79_parameters,
        pinned_sequence=pinned_sequence,
        pinned_head_sha256=pinned_head_sha256)
    if status != (False, "FORK_INCIDENT_QUARANTINED_GO13_HOLD"):
        return False, "SOURCE_QUARANTINE_NOT_VERIFIED", None
    try:
        source.execute("BEGIN")
        try:
            v78 = v79_parameters["v78_parameters"]\n            custodians = v78["v77_parameters"]["v76_parameters"][\n                "independent_custodians"]\n            observed = _verify_archive_chain(\n                source, custodians=custodians,\n                historical_checkpoints=v78["historical_checkpoints"],\n                observers=v79_parameters["independent_observers"])\n            if observed is None or observed[:2] != (\n                pinned_sequence, pinned_head_sha256):\n                return False, "SOURCE_CHANGED_SINCE_PIN", None\n            rows = _archive_snapshot(source)
            if (len(rows) != pinned_sequence or
                rows[-1]["head_sha256"] != pinned_head_sha256):
                return False, "SOURCE_CHANGED_SINCE_PIN", None
            raw = _canonical(rows)
            if not 0 < len(raw) <= MAX_SNAPSHOT_BYTES:
                return False, "SOURCE_SNAPSHOT_INVALID_SIZE", None
            return True, "FROZEN_SNAPSHOT_INFORMATIONAL_GO13_HOLD", raw
        finally:
            source.rollback()
    except (sqlite3.Error, ValueError, TypeError, KeyError, AttributeError,
            OverflowError):
        if source.in_transaction:
            source.rollback()
        return False, "SOURCE_SNAPSHOT_FAILED", None


def verify_dual_recipient_readback(*,
    handoff_db: sqlite3.Connection,
    handoff_bundle: Mapping[str, Any],
    pinned_handoff_sequence: int,
    pinned_handoff_head_sha256: str,
    sender_keys: Mapping[str, bytes],
    recipient_keys: Mapping[str, bytes],
    pinned_source_sequence: int,
    pinned_source_head_sha256: str,
    frozen_snapshot: bytes,
    delivered_copies: Mapping[str, bytes],
    readback_receipts: list[dict],
    independently_pinned_readbacks_sha256: str,
) -> tuple[bool, str]:
    """Verify exact snapshot bytes, the registered handoff, and two receipts."""
    try:
        if (not isinstance(handoff_db, sqlite3.Connection)
            or handoff_db.in_transaction
            or not isinstance(handoff_bundle, Mapping)
            or not isinstance(sender_keys, Mapping)
            or not isinstance(recipient_keys, Mapping)
            or len(recipient_keys) != 2
            or not isinstance(delivered_copies, Mapping)
            or set(delivered_copies) != set(recipient_keys)
            or not isinstance(readback_receipts, list)
            or len(readback_receipts) != 2
            or type(pinned_source_sequence) is not int
            or pinned_source_sequence < 1
            or type(pinned_handoff_sequence) is not int
            or pinned_handoff_sequence < 1
            or not _hex(pinned_source_head_sha256)
            or not _hex(pinned_handoff_head_sha256)
            or not _hex(independently_pinned_readbacks_sha256)
            or not isinstance(frozen_snapshot, bytes)
            or not 0 < len(frozen_snapshot) <= MAX_SNAPSHOT_BYTES
            or any(not isinstance(blob, bytes) for blob in
                   delivered_copies.values())):
            return False, "INVALID_READBACK_CONFIGURATION"
        # Ensure the transported bytes are EXACTLY one canonical v8.0
        # snapshot, and that their last row matches the externally pinned
        # source checkpoint; do not accept alternate JSON whitespace.
        import json
        records = json.loads(frozen_snapshot)
        if (not isinstance(records, list)
            or len(records) != pinned_source_sequence
            or not records or
            not isinstance(records[-1], dict)
            or records[-1].get("head_sha256") != pinned_source_head_sha256
            or _canonical(records) != frozen_snapshot):
            return False, "FROZEN_SNAPSHOT_PIN_MISMATCH"
        snapshot_hash = _digest(records)
        ident = _verify_bundle(
            handoff_bundle, sender_keys=sender_keys,
            recipient_keys=recipient_keys,
            source_sequence=pinned_source_sequence,
            source_head_sha256=pinned_source_head_sha256,
            archive_sha256=snapshot_hash)
        register = inspect_handoff_register(
            handoff_db, sender_keys=sender_keys,
            recipient_keys=recipient_keys,
            independently_pinned_sequence=pinned_handoff_sequence,
            independently_pinned_head_sha256=pinned_handoff_head_sha256)
        if register != (True, "VERIFIED_INFORMATIONAL_GO13_HOLD"):
            return False, "HANDOFF_REGISTER_NOT_VERIFIED"
        handoff_db.execute("BEGIN")
        try:
            registered = handoff_db.execute(
                "SELECT evidence_json FROM rio_v81_handoffs "
                "WHERE transfer_id=?", (ident,)).fetchone()
            if (registered is None or
                registered[0].encode() != _canonical(handoff_bundle)):
                return False, "HANDOFF_BUNDLE_NOT_REGISTERED"
        finally:
            handoff_db.rollback()
        for recipient, delivered in delivered_copies.items():
            if delivered != frozen_snapshot:
                return False, "RECIPIENT_SNAPSHOT_DIVERGENCE"
        if (_digest({"readback_receipts": readback_receipts,
                     "snapshot_sha256": snapshot_hash,
                     "handoff_sha256": _digest(handoff_bundle)})
            != independently_pinned_readbacks_sha256):
            return False, "INDEPENDENT_READBACK_PIN_MISMATCH"
        seen = set()
        for receipt in readback_receipts:
            if (not isinstance(receipt, dict)
                or set(receipt) != {"payload", "signature"}
                or not isinstance(receipt["payload"], dict)
                or set(receipt["payload"]) != RECEIPT_FIELDS
                or len(_canonical(receipt)) > MAX_RECEIPT_BYTES):
                return False, "MALFORMED_READBACK_RECEIPT"
            p = receipt["payload"]
            signer = p["signer_id"]
            if signer not in recipient_keys or signer in seen:
                return False, "DUPLICATE_OR_UNKNOWN_RECIPIENT"
            if (type(p["version"]) is not int or p["version"] != 1
                or p["scope"] != READBACK_SCOPE or p["go13"] != "HOLD"
                or p["transfer_id"] != ident
                or p["handoff_sha256"] != _digest(handoff_bundle)
                or p["snapshot_sha256"] != snapshot_hash
                or type(p["snapshot_size"]) is not int
                or p["snapshot_size"] != len(frozen_snapshot)
                or type(p["source_sequence"]) is not int
                or p["source_sequence"] != pinned_source_sequence
                or p["source_head_sha256"] != pinned_source_head_sha256):
                return False, "READBACK_RECEIPT_BINDING_MISMATCH"
            public = recipient_keys[signer]
            Ed25519PublicKey.from_public_bytes(public).verify(
                _sig(receipt["signature"]),
                READBACK_DOMAIN + signer.encode() + b"\x00" + _canonical(p))
            seen.add(signer)
        if seen != set(recipient_keys):
            return False, "INCOMPLETE_READBACK_QUORUM"
        return True, "VERIFIED_READBACK_INFORMATIONAL_GO13_HOLD"
    except (sqlite3.Error, ValueError, TypeError, KeyError, AttributeError,
            OverflowError, InvalidSignature):
        if isinstance(handoff_db, sqlite3.Connection) and handoff_db.in_transaction:
            handoff_db.rollback()
        return False, "READBACK_EVIDENCE_INVALID"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
