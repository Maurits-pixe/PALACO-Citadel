"""RIO v8.1 signed off-host fork-archive custody and replay-safe handoff.

Append-only handoff register: exact source archive snapshot, a sender signature
and two distinct recipient confirmations are required before recording.
A handoff preserves fork quarantine and grants no operational authority.
Independently retained heads, key roots, and off-host custody are external
requirements. GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v80_fork_archive import (
    inspect_fork_archive, MAX_ENTRIES as ARCHIVE_MAX_ENTRIES,
)
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN = b"PALACO-RIO-V81-SIGNED-INCIDENT-HANDOFF\x00"
GENESIS = hashlib.sha256(b"PALACO-RIO-V81-HANDOFF-GENESIS").hexdigest()
SCOPE = "RIO-VISITCARD-V8.1-INCIDENT-HANDOFF"
MAX_TRANSFERS = 4096
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
FIELDS = {
    "version", "scope", "transfer_id", "source_sequence",
    "source_head_sha256", "archive_sha256", "sender_id",
    "recipient_ids", "go13",
}


def initialize_handoff_register(db: sqlite3.Connection) -> None:
    if not isinstance(db, sqlite3.Connection) or db.in_transaction:
        raise ValueError("invalid handoff register")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS rio_v81_handoffs(
      sequence INTEGER PRIMARY KEY,
      transfer_id TEXT NOT NULL UNIQUE,
      evidence_json TEXT NOT NULL,
      previous_sha256 TEXT NOT NULL,
      head_sha256 TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS rio_v81_no_update
      BEFORE UPDATE ON rio_v81_handoffs
      BEGIN SELECT RAISE(ABORT,'immutable handoff'); END;
    CREATE TRIGGER IF NOT EXISTS rio_v81_no_delete
      BEFORE DELETE ON rio_v81_handoffs
      BEGIN SELECT RAISE(ABORT,'immutable handoff'); END;
    """)


def _archive_snapshot(db: sqlite3.Connection) -> list[dict]:
    rows = db.execute(
        "SELECT sequence,evidence_json,previous_sha256,head_sha256 "
        "FROM rio_v80_fork_archive ORDER BY sequence").fetchall()
    if not 0 < len(rows) <= ARCHIVE_MAX_ENTRIES:
        raise ValueError("fork archive must be nonempty")
    snapshot = [
        {"sequence":seq, "evidence_json":raw,
         "previous_sha256":previous, "head_sha256":head}
        for seq,raw,previous,head in rows
    ]
    if len(_canonical(snapshot)) > MAX_SNAPSHOT_BYTES:
        raise ValueError("snapshot oversized")
    return snapshot


def archive_snapshot_digest(db: sqlite3.Connection) -> str:
    """Canonical source snapshot digest, never an externally trusted pin."""
    return _digest(_archive_snapshot(db))


def _verify_bundle(
    bundle: Any, *,
    sender_keys: Mapping[str, bytes],
    recipient_keys: Mapping[str, bytes],
    source_sequence: int, source_head_sha256: str,
    archive_sha256: str,
) -> str:
    if (not isinstance(bundle, dict)
        or set(bundle) != {"payload","sender_signature","recipient_signatures"}):
        raise ValueError("bundle shape")
    payload = bundle["payload"]
    if (not isinstance(payload, dict) or set(payload) != FIELDS
        or type(payload["version"]) is not int or payload["version"] != 1
        or payload["scope"] != SCOPE or payload["go13"] != "HOLD"
        or not isinstance(payload["transfer_id"], str)
        or not 1 <= len(payload["transfer_id"]) <= 128
        or type(payload["source_sequence"]) is not int
        or payload["source_sequence"] != source_sequence
        or payload["source_head_sha256"] != source_head_sha256
        or payload["archive_sha256"] != archive_sha256):
        raise ValueError("payload mismatch")
    sender = payload["sender_id"]
    recipients = payload["recipient_ids"]
    if (not isinstance(sender, str) or sender not in sender_keys
        or not isinstance(recipients, list) or len(recipients) != 2
        or any(not isinstance(n,str) or n not in recipient_keys for n in recipients)
        or recipients[0] == recipients[1] or sender in recipients
        or not isinstance(bundle["recipient_signatures"], dict)
        or set(bundle["recipient_signatures"]) != set(recipients)):
        raise ValueError("custody roster mismatch")
    used_keys = [sender_keys[sender], *(recipient_keys[n] for n in recipients)]
    if (len(set(used_keys)) != 3
        or any(not isinstance(k,bytes) or len(k) != 32 for k in used_keys)):
        raise ValueError("custody keys not independent")
    data = _canonical(payload)
    Ed25519PublicKey.from_public_bytes(sender_keys[sender]).verify(
        _sig(bundle["sender_signature"]),
        DOMAIN + sender.encode() + b"\x00" + data)
    for recipient in recipients:
        Ed25519PublicKey.from_public_bytes(recipient_keys[recipient]).verify(
            _sig(bundle["recipient_signatures"][recipient]),
            DOMAIN + recipient.encode() + b"\x00" + data)
    return payload["transfer_id"]


def _chain(db: sqlite3.Connection, *,
    sender_keys: Mapping[str, bytes],
    recipient_keys: Mapping[str, bytes],
) -> tuple[int,str,set[str]] | None:
    try:
        rows=db.execute(
            "SELECT sequence,transfer_id,evidence_json,previous_sha256,"
            "head_sha256 FROM rio_v81_handoffs ORDER BY sequence").fetchall()
        if len(rows) > MAX_TRANSFERS:
            return None
        head=GENESIS
        ids=set()
        for index,(seq,transfer_id,raw,previous,saved) in enumerate(rows,1):
            if (type(seq) is not int or seq != index or previous != head
                or not isinstance(raw,str) or len(raw.encode()) > 8192
                or not _hex(saved) or transfer_id in ids):
                return None
            obj=json.loads(raw)
            if _canonical(obj) != raw.encode():
                return None
            p=obj["payload"]
            ident=_verify_bundle(obj,
                sender_keys=sender_keys,recipient_keys=recipient_keys,
                source_sequence=p["source_sequence"],
                source_head_sha256=p["source_head_sha256"],
                archive_sha256=p["archive_sha256"])
            if transfer_id != ident:
                return None
            expected=_digest({
                "version":1,"sequence":index,"previous_sha256":head,
                "evidence_sha256":_digest(obj),"go13":"HOLD"})
            if expected != saved:
                return None
            ids.add(ident)
            head=saved
        return len(rows),head,ids
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError,InvalidSignature):
        return None


def register_incident_handoff(
    source_db: sqlite3.Connection, destination_db: sqlite3.Connection, *,
    v79_parameters: Mapping[str,Any],
    independently_pinned_source_sequence: int,
    independently_pinned_source_head_sha256: str,
    bundle: Any, sender_keys: Mapping[str,bytes],
    recipient_keys: Mapping[str,bytes],
    independently_pinned_register_sequence: int,
    independently_pinned_register_head_sha256: str,
) -> tuple[bool,str,int|None,str|None]:
    """Record only a fully verified, quarantined fork archive transfer."""
    if (not isinstance(source_db,sqlite3.Connection)
        or not isinstance(destination_db,sqlite3.Connection)
        or source_db is destination_db
        or source_db.in_transaction or destination_db.in_transaction
        or type(independently_pinned_source_sequence) is not int
        or independently_pinned_source_sequence < 1
        or type(independently_pinned_register_sequence) is not int
        or not 0 <= independently_pinned_register_sequence < MAX_TRANSFERS
        or not _hex(independently_pinned_source_head_sha256)
        or not _hex(independently_pinned_register_head_sha256)):
        return False,"INVALID_HANDOFF_CAS",None,None
    try:
        result=inspect_fork_archive(source_db,
            v79_parameters=v79_parameters,
            pinned_sequence=independently_pinned_source_sequence,
            pinned_head_sha256=independently_pinned_source_head_sha256)
        if result != (False,"FORK_INCIDENT_QUARANTINED_GO13_HOLD"):
            return False,"SOURCE_FORK_QUARANTINE_NOT_VERIFIED",None,None
        digest=archive_snapshot_digest(source_db)
        transfer_id=_verify_bundle(bundle,
            sender_keys=sender_keys,recipient_keys=recipient_keys,
            source_sequence=independently_pinned_source_sequence,
            source_head_sha256=independently_pinned_source_head_sha256,
            archive_sha256=digest)
        raw=_canonical(bundle)
        if len(raw) > 8192:
            return False,"HANDOFF_EVIDENCE_OVERSIZED",None,None
        destination_db.execute("BEGIN IMMEDIATE")
        chain=_chain(destination_db,sender_keys=sender_keys,
                     recipient_keys=recipient_keys)
        if (chain is None or chain[:2] != (
            independently_pinned_register_sequence,
            independently_pinned_register_head_sha256)):
            destination_db.rollback()
            return False,"HANDOFF_REGISTER_ROLLBACK_OR_CONFLICT",None,None
        if transfer_id in chain[2]:
            destination_db.rollback()
            return False,"TRANSFER_REPLAY_BLOCKED",None,None
        seq=chain[0]+1
        head=_digest({"version":1,"sequence":seq,
                      "previous_sha256":chain[1],
                      "evidence_sha256":_digest(bundle),"go13":"HOLD"})
        destination_db.execute(
            "INSERT INTO rio_v81_handoffs "
            "(sequence,transfer_id,evidence_json,previous_sha256,head_sha256) "
            "VALUES(?,?,?,?,?)",
            (seq,transfer_id,raw.decode(),chain[1],head))
        verified=_chain(destination_db,sender_keys=sender_keys,
                         recipient_keys=recipient_keys)
        if verified is None or verified[:2] != (seq,head):
            destination_db.rollback()
            return False,"HANDOFF_POSTWRITE_INVALID",None,None
        destination_db.commit()
        return True,"RECORDED_QUARANTINED_GO13_HOLD",seq,head
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError,InvalidSignature):
        if destination_db.in_transaction:
            destination_db.rollback()
        return False,"HANDOFF_EVIDENCE_INVALID",None,None


def inspect_handoff_register(db: sqlite3.Connection, *,
    sender_keys: Mapping[str,bytes],recipient_keys: Mapping[str,bytes],
    independently_pinned_sequence: int,
    independently_pinned_head_sha256: str,
) -> tuple[bool,str]:
    if (not isinstance(db,sqlite3.Connection) or db.in_transaction
        or type(independently_pinned_sequence) is not int
        or not 0 <= independently_pinned_sequence <= MAX_TRANSFERS
        or not _hex(independently_pinned_head_sha256)):
        return False,"INVALID_REGISTER_PIN"
    try:
        db.execute("BEGIN")
        try:
            chain=_chain(db,sender_keys=sender_keys,
                         recipient_keys=recipient_keys)
        finally:
            db.rollback()
        if chain is None or chain[:2] != (
            independently_pinned_sequence, independently_pinned_head_sha256):
            return False,"HANDOFF_REGISTER_ROLLBACK_OR_CONFLICT"
        return True,"VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError):
        if db.in_transaction:
            db.rollback()
        return False,"HANDOFF_INSPECTION_FAILED"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
