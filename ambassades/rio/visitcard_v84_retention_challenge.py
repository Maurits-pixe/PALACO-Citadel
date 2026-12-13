"""RIO v8.4 independently pinned retention challenges and byte readbacks.

A challenge requires two independently signed responses over byte ranges from
the frozen v8.2 archive. This is a bounded possession check, not an assurance
of long-term storage. A separate append-only replay journal records challenges.
GO-13 remains DRAFT/HOLD/DENY. No execution rights are granted.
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
from visitcard_v83_retention import inspect_retention_registry
from visitcard_v82_snapshot_readback import verify_dual_recipient_readback
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN = b"PALACO-RIO-V84-RETENTION-CHALLENGE\x00"
SCOPE = "RIO-VISITCARD-V8.4-RETENTION-CHALLENGE"
GENESIS = hashlib.sha256(b"PALACO-RIO-V84-CHALLENGE-GENESIS").hexdigest()
MAX_SAMPLE_SIZE = 4096
MAX_CHALLENGES = 4096
MAX_EVIDENCE_BYTES = 16384
FIELDS = {
    "version", "scope", "recipient_id", "challenge_nonce",
    "transfer_id", "source_head_sha256", "snapshot_sha256",
    "offset", "length", "sample_sha256", "go13",
}


def initialize_challenge_register(db: sqlite3.Connection) -> None:
    if not isinstance(db, sqlite3.Connection) or db.in_transaction:
        raise ValueError("invalid challenge connection")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS rio_v84_challenges(
      sequence INTEGER PRIMARY KEY,
      challenge_nonce TEXT NOT NULL UNIQUE,
      evidence_json TEXT NOT NULL,
      previous_sha256 TEXT NOT NULL,
      head_sha256 TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS rio_v84_no_update
      BEFORE UPDATE ON rio_v84_challenges
      BEGIN SELECT RAISE(ABORT,'immutable challenge evidence'); END;
    CREATE TRIGGER IF NOT EXISTS rio_v84_no_delete
      BEFORE DELETE ON rio_v84_challenges
      BEGIN SELECT RAISE(ABORT,'immutable challenge evidence'); END;
    """)


def _check_responses(*, evidence: Any, recipient_keys: Mapping[str,bytes],
    snapshot: bytes) -> str:
    if (not isinstance(evidence, dict) or set(evidence) != {
        "challenge", "responses"} or not isinstance(evidence["challenge"],dict)
        or not isinstance(evidence["responses"],list)
        or len(evidence["responses"]) != 2 or not isinstance(snapshot,bytes)
        or not isinstance(recipient_keys,Mapping) or len(recipient_keys) != 2
        or len(set(recipient_keys.values())) != 2):
        raise ValueError("invalid challenge evidence")
    ch = evidence["challenge"]
    if set(ch) != {"nonce","transfer_id","source_head_sha256",
                    "snapshot_sha256","offset","length","go13"}:
        raise ValueError("invalid challenge shape")
    nonce = ch["nonce"]
    offset, length = ch["offset"],ch["length"]
    if (not isinstance(nonce,str) or len(nonce) != 64
        or not _hex(nonce) or nonce == "0"*64
        or not isinstance(ch["transfer_id"],str)
        or not ch["transfer_id"] or not _hex(ch["source_head_sha256"])
        or not _hex(ch["snapshot_sha256"])
        or ch["go13"] != "HOLD"
        or type(offset) is not int or type(length) is not int
        or offset < 0 or length < 1 or length > MAX_SAMPLE_SIZE
        or offset + length > len(snapshot)
        or ch["snapshot_sha256"] != _digest(json.loads(snapshot))):
        raise ValueError("invalid challenge binding")
    sample_sha = hashlib.sha256(snapshot[offset:offset+length]).hexdigest()
    seen = set()
    for signed in evidence["responses"]:
        if (not isinstance(signed,dict)
            or set(signed) != {"payload","signature"}
            or not isinstance(signed["payload"],dict)
            or set(signed["payload"]) != FIELDS):
            raise ValueError("malformed response")
        p = signed["payload"]
        name = p["recipient_id"]
        if (name not in recipient_keys or name in seen
            or type(p["version"]) is not int or p["version"] != 1
            or p["scope"] != SCOPE or p["challenge_nonce"] != nonce
            or p["transfer_id"] != ch["transfer_id"]
            or p["source_head_sha256"] != ch["source_head_sha256"]
            or p["snapshot_sha256"] != ch["snapshot_sha256"]
            or type(p["offset"]) is not int or p["offset"] != offset
            or type(p["length"]) is not int or p["length"] != length
            or p["sample_sha256"] != sample_sha or p["go13"] != "HOLD"):
            raise ValueError("incorrect response binding")
        pub=recipient_keys[name]
        if not isinstance(pub,bytes) or len(pub) != 32:
            raise ValueError("invalid recipient public key")
        Ed25519PublicKey.from_public_bytes(pub).verify(
            _sig(signed["signature"]),
            DOMAIN + name.encode() + b"\x00" + _canonical(p))
        seen.add(name)
    if seen != set(recipient_keys):
        raise ValueError("missing recipient")
    return nonce


def _chain(db:sqlite3.Connection,recipient_keys:Mapping[str,bytes],
           snapshot:bytes)->tuple[int,str,set[str]] | None:
    try:
        rows=db.execute(
            "SELECT sequence,challenge_nonce,evidence_json,previous_sha256,"
            "head_sha256 FROM rio_v84_challenges ORDER BY sequence").fetchall()
        if len(rows) > MAX_CHALLENGES:
            return None
        prior=GENESIS
        nonces=set()
        for index,(seq,nonce,raw,previous,saved) in enumerate(rows,1):
            if (type(seq) is not int or seq != index or previous != prior
                or not isinstance(raw,str)
                or not 0 < len(raw.encode()) <= MAX_EVIDENCE_BYTES
                or not _hex(saved) or nonce in nonces):
                return None
            evidence=json.loads(raw)
            if _canonical(evidence) != raw.encode():
                return None
            observed=_check_responses(evidence=evidence,
                recipient_keys=recipient_keys,snapshot=snapshot)
            if nonce != observed:
                return None
            expected=_digest({"version":1,"sequence":index,
                "previous_sha256":prior,"evidence_sha256":_digest(evidence),
                "go13":"HOLD"})
            if expected != saved:
                return None
            nonces.add(nonce)
            prior=expected
        return len(rows),prior,nonces
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError,InvalidSignature):
        return None


def inspect_challenge_register(db:sqlite3.Connection, *,
    recipient_keys:Mapping[str,bytes],frozen_snapshot:bytes,
    pinned_sequence:int,pinned_head_sha256:str)->tuple[bool,str]:
    if (not isinstance(db,sqlite3.Connection) or db.in_transaction
        or type(pinned_sequence) is not int
        or not 0 <= pinned_sequence <= MAX_CHALLENGES
        or not _hex(pinned_head_sha256)):
        return False,"INVALID_CHALLENGE_PIN"
    try:
        db.execute("BEGIN")
        try:
            state=_chain(db,recipient_keys,frozen_snapshot)
        finally:
            db.rollback()
        if state is None or state[:2] != (pinned_sequence,pinned_head_sha256):
            return False,"CHALLENGE_REGISTER_ROLLBACK_OR_CONFLICT"
        return True,"VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError):
        if db.in_transaction:
            db.rollback()
        return False,"CHALLENGE_INSPECTION_FAILED"


def record_independent_challenge(db:sqlite3.Connection, *,
    v82_parameters:Mapping[str,Any],
    retention_db:sqlite3.Connection,
    pinned_retention_sequence:int,
    pinned_retention_head_sha256:str,
    evidence:Any,
    independently_pinned_challenge_sha256:str,
    pinned_sequence:int,pinned_head_sha256:str
) -> tuple[bool,str,int|None,str|None]:
    if (not isinstance(db,sqlite3.Connection) or db.in_transaction
        or not isinstance(retention_db,sqlite3.Connection)
        or type(pinned_sequence) is not int
        or not 0 <= pinned_sequence < MAX_CHALLENGES
        or not _hex(pinned_head_sha256)
        or not _hex(independently_pinned_challenge_sha256)):
        return False,"INVALID_CHALLENGE_CAS",None,None
    try:
        ok, reason=verify_dual_recipient_readback(**v82_parameters)
        if not ok:
            return False,"V82_"+reason,None,None
        recipients=v82_parameters["recipient_keys"]
        retention=inspect_retention_registry(retention_db,
            recipient_keys=recipients,
            pinned_sequence=pinned_retention_sequence,
            pinned_head_sha256=pinned_retention_head_sha256)
        if retention != (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"):
            return False,"RETENTION_NOT_VERIFIED",None,None
        frozen=v82_parameters["frozen_snapshot"]
        if _digest(evidence) != independently_pinned_challenge_sha256:
            return False,"INDEPENDENT_CHALLENGE_PIN_MISMATCH",None,None
        nonce=_check_responses(evidence=evidence,
            recipient_keys=recipients,snapshot=frozen)
        ch=evidence["challenge"]
        if (ch["transfer_id"] != v82_parameters["handoff_bundle"][
                "payload"]["transfer_id"]
            or ch["source_head_sha256"] != v82_parameters[
                "pinned_source_head_sha256"]):
            return False,"CHALLENGE_HANDOFF_MISMATCH",None,None
        raw=_canonical(evidence)
        if len(raw) > MAX_EVIDENCE_BYTES:
            return False,"CHALLENGE_OVERSIZED",None,None
        db.execute("BEGIN IMMEDIATE")
        state=_chain(db,recipients,frozen)
        if state is None or state[:2] != (pinned_sequence,pinned_head_sha256):
            db.rollback()
            return False,"CHALLENGE_CAS_OR_HISTORY_INVALID",None,None
        if nonce in state[2]:
            db.rollback()
            return False,"CHALLENGE_NONCE_REPLAY",None,None
        seq=state[0]+1
        head=_digest({"version":1,"sequence":seq,
            "previous_sha256":state[1],"evidence_sha256":_digest(evidence),
            "go13":"HOLD"})
        db.execute("INSERT INTO rio_v84_challenges "
            "(sequence,challenge_nonce,evidence_json,previous_sha256,head_sha256)"
            " VALUES(?,?,?,?,?)",(seq,nonce,raw.decode(),state[1],head))
        confirmed=_chain(db,recipients,frozen)
        if confirmed is None or confirmed[:2] != (seq,head):
            db.rollback()
            return False,"CHALLENGE_POSTWRITE_INVALID",None,None
        db.commit()
        return True,"RECORDED_QUARANTINED_GO13_HOLD",seq,head
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError,InvalidSignature):
        if db.in_transaction:
            db.rollback()
        return False,"CHALLENGE_EVIDENCE_INVALID",None,None


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
