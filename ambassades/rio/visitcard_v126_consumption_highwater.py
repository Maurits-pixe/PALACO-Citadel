"""Read-only consumption history reconciliation against independent signed pins.

The caller supplies the current external checkpoint, previous history and
trusted witness keys. No local checkpoint is allowed to bootstrap trust.
This module is informational and does not authorize or consume receipts.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

DOMAIN=b"PALACO-RIO-V126-CONSUMPTION-HIGHWATER\x00"
SCOPE="RIO-VISITCARD-V12.6-CONSUMPTION-HIGHWATER"
MAX_RECORDS=4096

def _hex(value):
    return type(value) is str and len(value)==64 and all(c in "0123456789abcdef" for c in value)

def validate_history(history):
    if type(history) is not list or len(history)>MAX_RECORDS:
        raise ValueError("invalid history")
    challenges=set()
    receipts=set()
    for seq,row in enumerate(history,1):
        if (type(row) is not dict or set(row)!={"sequence","challenge","receipt_sha256"}
            or type(row["sequence"]) is not int or row["sequence"]!=seq
            or not _hex(row["challenge"]) or not _hex(row["receipt_sha256"])
            or row["challenge"] in challenges or row["receipt_sha256"] in receipts):
            raise ValueError("invalid consumption record")
        challenges.add(row["challenge"])
        receipts.add(row["receipt_sha256"])
    return {(r["challenge"],r["receipt_sha256"]) for r in history}

def subject(identity,history,previous_history):
    if not _hex(identity):
        raise ValueError("invalid identity")
    validate_history(history)
    validate_history(previous_history)
    if history[:len(previous_history)]!=previous_history:
        raise ValueError("history rollback or fork")
    return {"version":1,"scope":SCOPE,"registry_identity":identity,
            "count":len(history),"history_sha256":_digest(history),
            "previous_count":len(previous_history),
            "previous_sha256":_digest(previous_history),"go13":"HOLD"}

def _verify_in_transaction(*,db,identity,history,previous_history,
        pinned_previous_sha256,pinned_checkpoint_sha256,checkpoint,witness_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"HIGHWATER_RUNTIME_INVALID"
        expected=subject(identity,history,previous_history)
        if expected["previous_sha256"]!=pinned_previous_sha256:
            return False,"HIGHWATER_PREVIOUS_PIN_MISMATCH"
        if (type(checkpoint) is not dict or set(checkpoint)!={"payload","signatures"}
            or _canonical(checkpoint["payload"])!=_canonical(expected)
            or _digest(checkpoint)!=pinned_checkpoint_sha256):
            return False,"HIGHWATER_CHECKPOINT_PIN_MISMATCH"
        if (type(witness_keys) is not dict or len(witness_keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or
                   type(k) is not bytes or len(k)!=32 for n,k in witness_keys.items())
            or len(set(witness_keys.values()))!=2
            or type(checkpoint["signatures"]) is not dict
            or set(checkpoint["signatures"])!=set(witness_keys)):
            return False,"HIGHWATER_QUORUM_INVALID"
        for name,key in witness_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(checkpoint["signatures"][name]),
                DOMAIN+name.encode()+b"\x00"+_canonical(expected))
        if db.execute("SELECT singleton,identity FROM rio_v124_identity").fetchall()!=[(1,identity)]:
            return False,"HIGHWATER_REGISTRY_IDENTITY_MISMATCH"
        rows=db.execute("SELECT challenge,receipt_sha256 FROM rio_v124_consumed LIMIT ?",(MAX_RECORDS+1,)).fetchall()
        if len(rows)>MAX_RECORDS or len(rows)!=len(history) or set(rows)!=validate_history(history):
            return False,"HIGHWATER_LOCAL_HISTORY_DIVERGENCE"
        return True,"VERIFIED_CONSUMPTION_HIGHWATER_INFORMATIONAL_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,InvalidSignature):
        return False,"INVALID_CONSUMPTION_HIGHWATER"

def verify_highwater(*,db,identity,history,previous_history,
        pinned_previous_sha256,pinned_checkpoint_sha256,checkpoint,witness_keys):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"HIGHWATER_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return _verify_in_transaction(db=db,identity=identity,history=history,
                previous_history=previous_history,pinned_previous_sha256=pinned_previous_sha256,
                pinned_checkpoint_sha256=pinned_checkpoint_sha256,checkpoint=checkpoint,
                witness_keys=witness_keys)
        finally:
            db.rollback()
    except sqlite3.Error:
        return False,"INVALID_CONSUMPTION_HIGHWATER"

def execution_permitted(*args,**kwargs):
    return False
