"""RIO v8.3 durable recipient retention register and cross-copy conflict guard.

Each recipient signs a content-bound retention declaration. SQLite's normal
mutation boundary is append-only; external high-water pins remain mandatory.
No release authority is created by a valid retention record. GO-13 HOLD/DENY.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_v82_snapshot_readback import verify_dual_recipient_readback
from visitcard_v81_signed_handoff import MAX_TRANSFERS
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN = b"PALACO-RIO-V83-DURABLE-RETENTION\x00"
SCOPE = "RIO-VISITCARD-V8.3-DURABLE-RETENTION"
GENESIS = hashlib.sha256(b"PALACO-RIO-V83-RETENTION-GENESIS").hexdigest()
MAX_RECORD_BYTES = 16384
FIELDS = {
    "version", "scope", "recipient_id", "transfer_id", "source_sequence",
    "source_head_sha256", "snapshot_sha256", "snapshot_size",
    "retention_epoch", "go13",
}


def initialize_retention_registry(db: sqlite3.Connection) -> None:
    if not isinstance(db, sqlite3.Connection) or db.in_transaction:
        raise ValueError("invalid connection")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS rio_v83_retention(
      sequence INTEGER PRIMARY KEY,
      transfer_id TEXT NOT NULL UNIQUE,
      signed_json TEXT NOT NULL,
      previous_sha256 TEXT NOT NULL,
      head_sha256 TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS rio_v83_no_update
      BEFORE UPDATE ON rio_v83_retention
      BEGIN SELECT RAISE(ABORT,'immutable retention'); END;
    CREATE TRIGGER IF NOT EXISTS rio_v83_no_delete
      BEFORE DELETE ON rio_v83_retention
      BEGIN SELECT RAISE(ABORT,'immutable retention'); END;
    """)


def _verify_claims(
    transfer_id: str, claims: Any, recipient_keys: Mapping[str, bytes],
    source_sequence: int, source_head: str, snapshot_sha256: str,
    snapshot_size: int,
) -> None:
    if (not isinstance(claims, list) or len(claims) != 2
        or not isinstance(recipient_keys, Mapping)
        or len(recipient_keys) != 2
        or not isinstance(transfer_id, str)
        or not 1 <= len(transfer_id) <= 128):
        raise ValueError("invalid claims")
    names = set()
    for claim in claims:
        if (not isinstance(claim, dict)
            or set(claim) != {"payload", "signature"}
            or not isinstance(claim["payload"], dict)
            or set(claim["payload"]) != FIELDS):
            raise ValueError("invalid claim shape")
        p = claim["payload"]
        name = p["recipient_id"]
        if (name not in recipient_keys or name in names
            or type(p["version"]) is not int or p["version"] != 1
            or p["scope"] != SCOPE or p["go13"] != "HOLD"
            or p["transfer_id"] != transfer_id
            or type(p["source_sequence"]) is not int
            or p["source_sequence"] != source_sequence
            or p["source_head_sha256"] != source_head
            or p["snapshot_sha256"] != snapshot_sha256
            or type(p["snapshot_size"]) is not int
            or p["snapshot_size"] != snapshot_size
            or type(p["retention_epoch"]) is not int
            or p["retention_epoch"] < 1):
            raise ValueError("invalid claim binding")
        pub=recipient_keys[name]
        if not isinstance(pub, bytes) or len(pub) != 32:
            raise ValueError("invalid recipient key")
        Ed25519PublicKey.from_public_bytes(pub).verify(
            _sig(claim["signature"]),
            DOMAIN + name.encode() + b"\x00" + _canonical(p))
        names.add(name)
    if names != set(recipient_keys) or len(set(recipient_keys.values())) != 2:
        raise ValueError("incomplete or reused recipient custody")


def _chain(db: sqlite3.Connection, recipient_keys: Mapping[str, bytes]
           ) -> tuple[int,str,dict[str,tuple[int,str,str]]] | None:
    try:
        rows=db.execute(
            "SELECT sequence,transfer_id,signed_json,previous_sha256,"
            "head_sha256 FROM rio_v83_retention ORDER BY sequence").fetchall()
        if len(rows) > MAX_TRANSFERS:
            return None
        head=GENESIS
        transfers={}
        states={}
        for index,(seq,transfer,raw,previous,saved) in enumerate(rows,1):
            if (type(seq) is not int or seq != index or previous != head
                or not isinstance(raw,str)
                or not 0 < len(raw.encode()) <= MAX_RECORD_BYTES
                or not _hex(saved) or transfer in transfers):
                return None
            obj=json.loads(raw)
            if (not isinstance(obj,dict)
                or set(obj) != {"transfer_id","source_sequence",
                                "source_head_sha256","snapshot_sha256",
                                "snapshot_size","retention_claims"}
                or _canonical(obj) != raw.encode()):
                return None
            _verify_claims(transfer,obj["retention_claims"],recipient_keys,
                obj["source_sequence"],obj["source_head_sha256"],
                obj["snapshot_sha256"],obj["snapshot_size"])
            if transfer != obj["transfer_id"]:
                return None
            key=obj["source_sequence"]
            state=(obj["source_head_sha256"],obj["snapshot_sha256"])
            if key in states and states[key] != state:
                return None
            states[key]=state
            digest=_digest({"version":1,"sequence":index,
                "previous_sha256":head,"record_sha256":_digest(obj),
                "go13":"HOLD"})
            if digest != saved:
                return None
            transfers[transfer]=(key,*state)
            head=saved
        return len(rows),head,transfers
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError,InvalidSignature):
        return None


def inspect_retention_registry(db: sqlite3.Connection, *,
    recipient_keys: Mapping[str,bytes], pinned_sequence: int,
    pinned_head_sha256: str,
) -> tuple[bool,str]:
    if (not isinstance(db,sqlite3.Connection) or db.in_transaction
        or type(pinned_sequence) is not int
        or not 0 <= pinned_sequence <= MAX_TRANSFERS
        or not _hex(pinned_head_sha256)):
        return False,"INVALID_RETENTION_PIN"
    try:
        db.execute("BEGIN")
        try:
            chain=_chain(db,recipient_keys)
        finally:
            db.rollback()
        if chain is None or chain[:2] != (pinned_sequence,pinned_head_sha256):
            return False,"RETENTION_ROLLBACK_OR_CONFLICT"
        return True,"VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError):
        if db.in_transaction:
            db.rollback()
        return False,"RETENTION_INSPECTION_FAILED"


def record_durable_retention(db: sqlite3.Connection, *,
    v82_parameters: Mapping[str,Any],
    retention_claims: list[dict],
    pinned_sequence: int, pinned_head_sha256: str,
) -> tuple[bool,str,int|None,str|None]:
    if (not isinstance(db,sqlite3.Connection) or db.in_transaction
        or type(pinned_sequence) is not int
        or not 0 <= pinned_sequence < MAX_TRANSFERS
        or not _hex(pinned_head_sha256)
        or not isinstance(v82_parameters,Mapping)):
        return False,"INVALID_RETENTION_CAS",None,None
    try:
        verified, reason=verify_dual_recipient_readback(**v82_parameters)
        if not verified:
            return False,"V82_"+reason,None,None
        bundle=v82_parameters["handoff_bundle"]
        p=bundle["payload"]
        source_sequence=v82_parameters["pinned_source_sequence"]
        source_head=v82_parameters["pinned_source_head_sha256"]
        raw=v82_parameters["frozen_snapshot"]
        snap=_digest(json.loads(raw))
        recipients=v82_parameters["recipient_keys"]
        claims=list(retention_claims)
        transfer=p["transfer_id"]
        _verify_claims(transfer,claims,recipients,source_sequence,
                       source_head,snap,len(raw))
        record={"transfer_id":transfer,"source_sequence":source_sequence,
                "source_head_sha256":source_head,"snapshot_sha256":snap,
                "snapshot_size":len(raw),"retention_claims":claims}
        canonical=_canonical(record)
        if len(canonical) > MAX_RECORD_BYTES:
            return False,"RETENTION_RECORD_OVERSIZED",None,None
        db.execute("BEGIN IMMEDIATE")
        chain=_chain(db,recipients)
        if chain is None or chain[:2] != (pinned_sequence,pinned_head_sha256):
            db.rollback()
            return False,"RETENTION_CAS_OR_REGISTER_INVALID",None,None
        if transfer in chain[2]:
            db.rollback()
            return False,"RETENTION_REPLAY_BLOCKED",None,None
        for seq,head,sha in chain[2].values():
            if seq == source_sequence and (head,sha) != (source_head,snap):
                db.rollback()
                return False,"CROSS_ARCHIVE_CONFLICT_QUARANTINED",None,None
        index=chain[0]+1
        new_head=_digest({"version":1,"sequence":index,
            "previous_sha256":chain[1],"record_sha256":_digest(record),
            "go13":"HOLD"})
        db.execute(
            "INSERT INTO rio_v83_retention"
            "(sequence,transfer_id,signed_json,previous_sha256,head_sha256)"
            " VALUES(?,?,?,?,?)",
            (index,transfer,canonical.decode(),chain[1],new_head))
        final=_chain(db,recipients)
        if final is None or final[:2] != (index,new_head):
            db.rollback()
            return False,"RETENTION_POSTWRITE_INVALID",None,None
        db.commit()
        return True,"RECORDED_QUARANTINED_GO13_HOLD",index,new_head
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError,InvalidSignature):
        if db.in_transaction:
            db.rollback()
        return False,"RETENTION_EVIDENCE_INVALID",None,None


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
