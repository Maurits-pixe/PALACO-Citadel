"""Verify and retain independent publication acknowledgements.

External trust roots and checkpoint pins are caller obligations.
Local storage cannot establish actual external publication or authorization.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex, _verify_in_transaction
from visitcard_v130_publication_outbox import request

DOMAIN=b"PALACO-RIO-V132-PUBLICATION-ACK\x00"
SCOPE="RIO-VISITCARD-V13.2-PUBLICATION-ACK"

def initialize(db):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid runtime")
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("""CREATE TABLE rio_v132_ack (
            sequence INTEGER PRIMARY KEY CHECK(sequence>0),
            request_sha256 TEXT NOT NULL UNIQUE,
            ack_sha256 TEXT NOT NULL UNIQUE,
            ack_json TEXT NOT NULL)""")
        for action in ("UPDATE","DELETE"):
            db.execute(f"""CREATE TRIGGER rio_v132_no_{action.lower()}
                BEFORE {action} ON rio_v132_ack
                BEGIN SELECT RAISE(ABORT,'immutable acknowledgement'); END""")
        db.commit()
    finally:
        if db.in_transaction:
            db.rollback()

def subject(intent,checkpoint_pin):
    if not _hex(checkpoint_pin):
        raise ValueError("invalid checkpoint pin")
    p=intent["checkpoint_subject"]
    return {"version":1,"scope":SCOPE,"registry_identity":p["registry_identity"],
        "sequence":p["count"],"request_sha256":_digest(intent),
        "prior_checkpoint_sha256":intent["prior_checkpoint_sha256"],
        "checkpoint_sha256":checkpoint_pin,"go13":"HOLD"}

def acknowledge(*,db,identity,prior_checkpoint_sha256,previous_history,
        next_history,highwater,ack,ack_keys,pinned_ack_sha256):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"INVALID_ACK_RUNTIME"
        intent=request(identity,prior_checkpoint_sha256,previous_history,next_history)
        if (type(highwater) is not dict or set(highwater)!={"history","previous_history",
            "pinned_previous_sha256","pinned_checkpoint_sha256","checkpoint","witness_keys"}
            or highwater["history"]!=next_history or highwater["previous_history"]!=previous_history):
            return False,"ACK_CHECKPOINT_TRANSITION_MISMATCH"
        expected=subject(intent,highwater["pinned_checkpoint_sha256"])
        if (type(ack) is not dict or set(ack)!={"payload","signatures"}
            or _canonical(ack["payload"])!=_canonical(expected)
            or _digest(ack)!=pinned_ack_sha256):
            return False,"ACK_SUBJECT_OR_PIN_MISMATCH"
        if (type(ack_keys) is not dict or len(ack_keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or
                   type(k) is not bytes or len(k)!=32 for n,k in ack_keys.items())
            or len(set(ack_keys.values()))!=2
            or type(ack["signatures"]) is not dict
            or set(ack["signatures"])!=set(ack_keys)):
            return False,"ACK_QUORUM_INVALID"
        hwkeys=highwater["witness_keys"]
        if set(ack_keys)&set(hwkeys) or set(ack_keys.values())&set(hwkeys.values()):
            return False,"ACK_WITNESS_REUSE"
        for name,key in ack_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(ack["signatures"][name]),
                DOMAIN+name.encode()+b"\x00"+_canonical(expected))
        db.execute("BEGIN IMMEDIATE")
        try:
            seq=len(next_history)
            pin=_digest(intent)
            if db.execute("SELECT request_sha256,request_json FROM rio_v130_publications WHERE sequence=?",(seq,)).fetchone()!=(pin,_canonical(intent).decode()):
                return False,"ACK_OUTBOX_MISSING_OR_DIVERGENT"
            verdict=_verify_in_transaction(db=db,identity=identity,**highwater)
            if verdict!=(True,"VERIFIED_CONSUMPTION_HIGHWATER_INFORMATIONAL_HOLD"):
                return False,"ACK_"+verdict[1]
            row=(pin,pinned_ack_sha256,_canonical(ack).decode())
            existing=db.execute("SELECT request_sha256,ack_sha256,ack_json FROM rio_v132_ack WHERE sequence=?",(seq,)).fetchone()
            if existing is not None:
                if existing!=row:
                    return False,"CONFLICTING_PUBLICATION_ACK"
                return True,"PUBLICATION_ACK_ALREADY_RECORDED_HOLD"
            db.execute("INSERT INTO rio_v132_ack VALUES (?,?,?,?)",(seq,*row))
            if db.execute("SELECT request_sha256,ack_sha256,ack_json FROM rio_v132_ack WHERE sequence=?",(seq,)).fetchone()!=row:
                return False,"ACK_READBACK_MISMATCH"
            db.commit()
            return True,"PUBLICATION_ACK_RECORDED_INFORMATIONAL_HOLD"
        finally:
            if db.in_transaction:
                db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,InvalidSignature):
        return False,"INVALID_PUBLICATION_ACK"

def execution_permitted(*args,**kwargs):
    return False
