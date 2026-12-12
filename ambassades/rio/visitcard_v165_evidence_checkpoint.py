"""Read-only evidence journal verification against externally trusted checkpoints.

Historical coverage begins at an explicitly pinned sequence; no legacy backfill.
Witness trust, freshness and custody of the current pin are external prerequisites.
"""
import json
import sqlite3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex

DOMAIN=b"PALACO-RIO-V165-EVIDENCE-CHECKPOINT\x00"
SCOPE="RIO-VISITCARD-V16.5-EVIDENCE-CHECKPOINT"
MAX_RECORDS=4096
MAX_INTENT_BYTES=2*1024*1024
MAX_READ_BYTES=32*1024*1024
FIELDS=("sequence","identity","challenge","receipt_sha256","request_sha256","global_sha256")

def validate_history(identity,start,history):
    if (not _hex(identity) or type(start) is not int or not 1<=start<=MAX_RECORDS
        or type(history) is not list or len(history)>MAX_RECORDS-start+1):
        raise ValueError("invalid evidence history")
    challenges=set()
    requests=set()
    for seq,row in enumerate(history,start):
        if (type(row) is not dict or set(row)!=set(FIELDS)
            or type(row["sequence"]) is not int or row["sequence"]!=seq
            or row["identity"]!=identity
            or not all(_hex(row[f]) for f in FIELDS[1:])
            or row["challenge"] in challenges or row["request_sha256"] in requests):
            raise ValueError("invalid evidence row")
        challenges.add(row["challenge"])
        requests.add(row["request_sha256"])

def subject(identity,start,history,previous_history,previous_checkpoint_sha256):
    validate_history(identity,start,history)
    validate_history(identity,start,previous_history)
    if (not _hex(previous_checkpoint_sha256) or len(previous_history)>len(history)
        or history[:len(previous_history)]!=previous_history):
        raise ValueError("invalid historical prefix")
    return {"version":1,"scope":SCOPE,"registry_identity":identity,"start_sequence":start,
        "count":len(history),"end_sequence":start+len(history)-1,
        "history_sha256":_digest(history),"previous_count":len(previous_history),
        "previous_history_sha256":_digest(previous_history),
        "previous_checkpoint_sha256":previous_checkpoint_sha256,"go13":"HOLD"}

def verify_in_transaction(*,db,identity,start,history,previous_history,
        pinned_previous_checkpoint_sha256,checkpoint,pinned_checkpoint_sha256,witness_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_EVIDENCE_CHECKPOINT_RUNTIME"
        expected=subject(identity,start,history,previous_history,pinned_previous_checkpoint_sha256)
        if (type(checkpoint) is not dict or set(checkpoint)!={"payload","signatures"}
            or _canonical(checkpoint["payload"])!=_canonical(expected)
            or not _hex(pinned_checkpoint_sha256)
            or _digest(checkpoint)!=pinned_checkpoint_sha256):
            return False,"EVIDENCE_CHECKPOINT_PIN_MISMATCH"
        if (type(witness_keys) is not dict or len(witness_keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
                   or type(k) is not bytes or len(k)!=32 for n,k in witness_keys.items())
            or len(set(witness_keys.values()))!=2
            or type(checkpoint["signatures"]) is not dict
            or set(checkpoint["signatures"])!=set(witness_keys)):
            return False,"EVIDENCE_CHECKPOINT_QUORUM_INVALID"
        for name,key in witness_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(checkpoint["signatures"][name]),DOMAIN+name.encode()+b"\x00"+_canonical(expected))
        if db.execute("SELECT singleton,identity FROM main.rio_v124_identity LIMIT 2").fetchall()!=[(1,identity)]:
            return False,"EVIDENCE_CHECKPOINT_IDENTITY_MISMATCH"
        if db.execute("SELECT type FROM main.sqlite_schema WHERE name='rio_v163_evidence'").fetchall()!=[("table",)]:
            return False,"EVIDENCE_CHECKPOINT_REGISTER_MISSING"
        rows=db.execute("SELECT sequence,identity,challenge,receipt_sha256,request_sha256,global_sha256 FROM main.rio_v163_evidence ORDER BY sequence LIMIT ?",(MAX_RECORDS+1,)).fetchall()
        if rows!=[tuple(r[f] for f in FIELDS) for r in history]:
            return False,"EVIDENCE_CHECKPOINT_HISTORY_DIVERGENCE"
        end=start+len(history)-1
        if db.execute("SELECT count(*),coalesce(max(sequence),0) FROM main.rio_v130_publications").fetchone()!=(end,end):
            return False,"EVIDENCE_CHECKPOINT_PUBLICATION_COVERAGE"
        if db.execute("SELECT count(*) FROM main.rio_v124_consumed").fetchone()!=(end,):
            return False,"EVIDENCE_CHECKPOINT_CONSUMPTION_COVERAGE"
        total=0
        for record in history:
            seq,_,challenge,receipt_pin,request_pin,_=(record[f] for f in FIELDS)
            if db.execute("SELECT receipt_sha256 FROM main.rio_v124_consumed WHERE challenge=?",(challenge,)).fetchone()!=(receipt_pin,):
                return False,"EVIDENCE_CHECKPOINT_CONSUMPTION_DIVERGENCE"
            row=db.execute("SELECT request_sha256,length(CAST(request_json AS BLOB)) FROM main.rio_v130_publications WHERE sequence=?",(seq,)).fetchone()
            if row is None or row[0]!=request_pin or type(row[1]) is not int or not 0<row[1]<=MAX_INTENT_BYTES:
                return False,"EVIDENCE_CHECKPOINT_PUBLICATION_DIVERGENCE"
            total+=row[1]
            if total>MAX_READ_BYTES:
                return False,"EVIDENCE_CHECKPOINT_READ_BUDGET"
            body=db.execute("SELECT request_json FROM main.rio_v130_publications WHERE sequence=?",(seq,)).fetchone()[0]
            intent=json.loads(body)
            if (_canonical(intent).decode()!=body or _digest(intent)!=request_pin
                or intent["history"][-1]!={"sequence":seq,"challenge":challenge,"receipt_sha256":receipt_pin}):
                return False,"EVIDENCE_CHECKPOINT_PUBLICATION_DIVERGENCE"
        return True,"VERIFIED_EVIDENCE_CHECKPOINT_INFORMATIONAL_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,InvalidSignature):
        return False,"INVALID_EVIDENCE_CHECKPOINT"

def verify_checkpoint(*,db,identity,start,history,previous_history,
        pinned_previous_checkpoint_sha256,checkpoint,pinned_checkpoint_sha256,witness_keys):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"INVALID_EVIDENCE_CHECKPOINT_RUNTIME"
        db.execute("BEGIN")
        try:
            return verify_in_transaction(db=db,identity=identity,start=start,
                history=history,previous_history=previous_history,
                pinned_previous_checkpoint_sha256=pinned_previous_checkpoint_sha256,
                checkpoint=checkpoint,pinned_checkpoint_sha256=pinned_checkpoint_sha256,
                witness_keys=witness_keys)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_EVIDENCE_CHECKPOINT"

def execution_permitted(*args,**kwargs):
    return False
