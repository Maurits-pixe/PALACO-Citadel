"""Local publication intents. No network publication or execution authority."""
import json
import sqlite3
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import subject, _hex

SCOPE="RIO-VISITCARD-V13.0-PUBLICATION-INTENT"
MAX_BYTES=2*1024*1024

def initialize(db):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid runtime")
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("""CREATE TABLE rio_v130_publications (
            sequence INTEGER PRIMARY KEY CHECK(sequence>0),
            request_sha256 TEXT NOT NULL UNIQUE,
            request_json TEXT NOT NULL)""")
        db.execute("""CREATE TRIGGER rio_v130_no_update BEFORE UPDATE ON rio_v130_publications
            BEGIN SELECT RAISE(ABORT,'immutable publication'); END""")
        db.execute("""CREATE TRIGGER rio_v130_no_delete BEFORE DELETE ON rio_v130_publications
            BEGIN SELECT RAISE(ABORT,'immutable publication'); END""")
        db.commit()
    finally:
        if db.in_transaction:
            db.rollback()

def request(identity,prior_checkpoint_sha256,previous_history,next_history):
    if not _hex(prior_checkpoint_sha256) or len(next_history)!=len(previous_history)+1:
        raise ValueError("invalid publication transition")
    payload=subject(identity,next_history,previous_history)
    return {"scope":SCOPE,"prior_checkpoint_sha256":prior_checkpoint_sha256,
            "checkpoint_subject":payload,"history":next_history,"go13":"HOLD"}

def enqueue_in_transaction(db,*,identity,prior_checkpoint_sha256,previous_history,next_history):
    if type(db) is not sqlite3.Connection or not db.in_transaction:
        raise ValueError("publication requires caller transaction")
    intent=request(identity,prior_checkpoint_sha256,previous_history,next_history)
    body=_canonical(intent)
    if len(body)>MAX_BYTES:
        raise ValueError("publication budget exceeded")
    pin=_digest(intent)
    seq=len(next_history)
    db.execute("INSERT INTO rio_v130_publications VALUES (?,?,?)",(seq,pin,body.decode()))
    if db.execute("SELECT request_sha256,request_json FROM rio_v130_publications WHERE sequence=?",(seq,)).fetchone()!=(pin,body.decode()):
        raise ValueError("publication readback mismatch")
    return pin

def recover_intent(db,*,identity,prior_checkpoint_sha256,previous_history,next_history):
    """Read an exact expected request, never create missing intent on recovery."""
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"INVALID_PUBLICATION_RUNTIME",None
        expected=request(identity,prior_checkpoint_sha256,previous_history,next_history)
        pin=_digest(expected)
        db.execute("BEGIN")
        try:
            row=db.execute("SELECT request_sha256,request_json FROM rio_v130_publications WHERE sequence=?",(len(next_history),)).fetchone()
            if row is None or row[0]!=pin or row[1]!=_canonical(expected).decode():
                return False,"PUBLICATION_INTENT_MISSING_OR_DIVERGENT",None
            if db.execute("SELECT singleton,identity FROM rio_v124_identity").fetchall()!=[(1,identity)]:
                return False,"PUBLICATION_IDENTITY_MISMATCH",None
            rows=db.execute("SELECT challenge,receipt_sha256 FROM rio_v124_consumed LIMIT 4097").fetchall()
            if len(rows)!=len(next_history) or set(rows)!={(r["challenge"],r["receipt_sha256"]) for r in next_history}:
                return False,"PUBLICATION_CONSUMPTION_DIVERGENCE",None
            return True,"PUBLICATION_INTENT_RECOVERED_HOLD",json.loads(row[1])
        finally:
            db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
        return False,"INVALID_PUBLICATION_INTENT",None

def execution_permitted(*args,**kwargs):
    return False
