"""Signed equivocation evidence for one independently trusted witness roster.

Current external roster and ledger pins are caller obligations.
Different signatures over the same claim are not equivocation.
No production authorization is granted.
"""
import json
import sqlite3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex
from visitcard_v132_publication_ack import DOMAIN,SCOPE

MAX_RECORDS=4096
MAX_BYTES=16384
FIELDS={"version","scope","registry_identity","sequence","request_sha256",
        "prior_checkpoint_sha256","checkpoint_sha256","go13"}

def verify_claim(envelope,keys,identity):
    if (type(keys) is not dict or len(keys)!=2
        or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
               or type(k) is not bytes or len(k)!=32 for n,k in keys.items())
        or len(set(keys.values()))!=2 or type(envelope) is not dict
        or set(envelope)!={"payload","signatures"}
        or type(envelope["signatures"]) is not dict
        or set(envelope["signatures"])!=set(keys)):
        raise ValueError("invalid witness quorum")
    p=envelope["payload"]
    if (type(p) is not dict or set(p)!=FIELDS
        or type(p["version"]) is not int or p["version"]!=1
        or p["scope"]!=SCOPE or p["go13"]!="HOLD"
        or not _hex(identity) or p["registry_identity"]!=identity
        or type(p["sequence"]) is not int or not 1<=p["sequence"]<=4096
        or any(not _hex(p[k]) for k in ("request_sha256","prior_checkpoint_sha256",
                                       "checkpoint_sha256"))):
        raise ValueError("invalid claim")
    for name,key in keys.items():
        Ed25519PublicKey.from_public_bytes(key).verify(
            _sig(envelope["signatures"][name]),
            DOMAIN+name.encode()+b"\x00"+_canonical(p))
    if len(_canonical(envelope))>MAX_BYTES:
        raise ValueError("claim exceeds budget")
    return p

def conflict(left,right,keys,identity):
    a=verify_claim(left,keys,identity)
    b=verify_claim(right,keys,identity)
    if a["sequence"]!=b["sequence"] or _canonical(a)==_canonical(b):
        raise ValueError("not a conflicting publication claim")
    ordered=sorted((left,right),key=_digest)
    return {"scope":"RIO-VISITCARD-V13.4-PUBLICATION-CONFLICT",
            "identity":identity,"sequence":a["sequence"],
            "witness_roster_sha256":_digest({n:k.hex() for n,k in keys.items()}),
            "claims":ordered,"go13":"HOLD"}

def initialize(db):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid runtime")
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("""CREATE TABLE rio_v134_conflicts (
            ordinal INTEGER PRIMARY KEY CHECK(ordinal>0),
            record_sha256 TEXT NOT NULL UNIQUE,record_json TEXT NOT NULL)""")
        for action in ("UPDATE","DELETE"):
            db.execute(f"""CREATE TRIGGER rio_v134_no_{action.lower()}
                BEFORE {action} ON rio_v134_conflicts
                BEGIN SELECT RAISE(ABORT,'immutable conflict'); END""")
        db.commit()
    finally:
        if db.in_transaction:
            db.rollback()

def _read(db,keys,identity):
    rows=db.execute("SELECT ordinal,record_sha256,length(CAST(record_json AS BLOB)) FROM rio_v134_conflicts ORDER BY ordinal LIMIT ?",(MAX_RECORDS+1,)).fetchall()
    if len(rows)>MAX_RECORDS:
        raise ValueError("ledger exceeds budget")
    result=[]
    seen=set()
    for i,(ordinal,pin,size) in enumerate(rows,1):
        if ordinal!=i or not _hex(pin) or pin in seen or not 0<size<=2*MAX_BYTES+1024:
            raise ValueError("invalid ledger row")
        body=db.execute("SELECT record_json FROM rio_v134_conflicts WHERE ordinal=?",(ordinal,)).fetchone()[0]
        record=json.loads(body)
        expected=conflict(*record["claims"],keys,identity)
        if _canonical(expected).decode()!=body or _digest(expected)!=pin:
            raise ValueError("conflict ledger integrity failure")
        seen.add(pin)
        result.append(expected)
    return result

def record_conflict(*,db,identity,keys,left,right,pinned_previous_sha256,pinned_next_sha256):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"INVALID_CONFLICT_RUNTIME"
        evidence=conflict(left,right,keys,identity)
        db.execute("BEGIN IMMEDIATE")
        try:
            if db.execute("SELECT singleton,identity FROM rio_v124_identity").fetchall()!=[(1,identity)]:
                return False,"CONFLICT_IDENTITY_MISMATCH"
            history=_read(db,keys,identity)
            if _digest(history)!=pinned_previous_sha256:
                return False,"CONFLICT_PREVIOUS_PIN_MISMATCH"
            if evidence in history:
                if pinned_next_sha256!=pinned_previous_sha256:
                    return False,"CONFLICT_NEXT_PIN_MISMATCH"
                return True,"CONFLICT_ALREADY_RECORDED_QUARANTINE_HOLD"
            if len(history)>=MAX_RECORDS:
                return False,"CONFLICT_CAPACITY_EXHAUSTED"
            expected=history+[evidence]
            if _digest(expected)!=pinned_next_sha256:
                return False,"CONFLICT_NEXT_PIN_MISMATCH"
            db.execute("INSERT INTO rio_v134_conflicts VALUES (?,?,?)",
                (len(expected),_digest(evidence),_canonical(evidence).decode()))
            if _read(db,keys,identity)!=expected:
                return False,"CONFLICT_READBACK_MISMATCH"
            db.commit()
            return True,"CONFLICT_RECORDED_QUARANTINE_HOLD"
        finally:
            if db.in_transaction:
                db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,InvalidSignature):
        return False,"INVALID_PUBLICATION_CONFLICT"

def inspect(*,db,identity,keys,pinned_history_sha256):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"INVALID_CONFLICT_RUNTIME"
        db.execute("BEGIN")
        try:
            if db.execute("SELECT singleton,identity FROM rio_v124_identity").fetchall()!=[(1,identity)]:
                return False,"CONFLICT_IDENTITY_MISMATCH"
            history=_read(db,keys,identity)
            if _digest(history)!=pinned_history_sha256:
                return False,"CONFLICT_HISTORY_PIN_MISMATCH"
            if history:
                return False,"AUTHENTIC_PUBLICATION_CONFLICT_QUARANTINED"
            return True,"VERIFIED_EMPTY_PUBLICATION_CONFLICT_LEDGER_HOLD"
        finally:
            db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,InvalidSignature):
        return False,"INVALID_PUBLICATION_CONFLICT_LEDGER"

def execution_permitted(*args,**kwargs):
    return False
