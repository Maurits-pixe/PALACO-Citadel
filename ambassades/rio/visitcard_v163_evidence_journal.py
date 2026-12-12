"""Local evidence fingerprint journal; external current pins remain mandatory.

No historical backfill and no authority. The caller owns the write transaction.
"""
import sqlite3
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
import json

TABLE="rio_v163_evidence"
MAX_RECORDS=4096

def append_in_transaction(db,*,identity,sequence,challenge,receipt_sha256,
                          request_sha256,global_sha256):
    if (type(db) is not sqlite3.Connection or not db.in_transaction
        or type(sequence) is not int or not 1<=sequence<=MAX_RECORDS
        or not all(_hex(v) for v in (identity,challenge,receipt_sha256,
                                    request_sha256,global_sha256))):
        raise ValueError("invalid evidence journal input")
    if db.execute("SELECT singleton,identity FROM main.rio_v124_identity LIMIT 2").fetchall()!=[(1,identity)]:
        raise ValueError("journal identity mismatch")
    if db.execute("SELECT receipt_sha256 FROM main.rio_v124_consumed WHERE challenge=?",
                  (challenge,)).fetchone()!=(receipt_sha256,):
        raise ValueError("journal consumption mismatch")
    row=db.execute("SELECT request_sha256,request_json FROM main.rio_v130_publications WHERE sequence=?",
                   (sequence,)).fetchone()
    if row is None or row[0]!=request_sha256:
        raise ValueError("journal publication mismatch")
    intent=json.loads(row[1])
    if (_digest(intent)!=request_sha256 or _canonical(intent).decode()!=row[1]
        or intent["history"][-1]!={"sequence":sequence,"challenge":challenge,
                                  "receipt_sha256":receipt_sha256}):
        raise ValueError("journal publication content mismatch")
    db.execute("""CREATE TABLE IF NOT EXISTS main.rio_v163_evidence(
        sequence INTEGER PRIMARY KEY CHECK(sequence>0),
        identity TEXT NOT NULL,challenge TEXT NOT NULL UNIQUE,
        receipt_sha256 TEXT NOT NULL,request_sha256 TEXT NOT NULL UNIQUE,
        global_sha256 TEXT NOT NULL)""")
    db.execute("""CREATE TRIGGER IF NOT EXISTS main.rio_v163_no_update
        BEFORE UPDATE ON rio_v163_evidence BEGIN
        SELECT RAISE(ABORT,'immutable evidence'); END""")
    db.execute("""CREATE TRIGGER IF NOT EXISTS main.rio_v163_no_delete
        BEFORE DELETE ON rio_v163_evidence BEGIN
        SELECT RAISE(ABORT,'immutable evidence'); END""")
    record=(sequence,identity,challenge,receipt_sha256,request_sha256,global_sha256)
    db.execute("INSERT INTO main.rio_v163_evidence VALUES (?,?,?,?,?,?)",record)
    if db.execute("SELECT * FROM main.rio_v163_evidence WHERE sequence=?",
                  (sequence,)).fetchone()!=record:
        raise ValueError("journal readback mismatch")

def inspect(db,*,identity,sequence,challenge,receipt_sha256,request_sha256,
            expected_global_sha256):
    try:
        if (type(db) is not sqlite3.Connection or db.in_transaction
            or type(sequence) is not int or not 1<=sequence<=MAX_RECORDS
            or not all(_hex(v) for v in (identity,challenge,receipt_sha256,
                                         request_sha256,expected_global_sha256))):
            return False,"INVALID_EVIDENCE_JOURNAL_INPUT"
        db.execute("BEGIN")
        try:
            if db.execute("SELECT singleton,identity FROM main.rio_v124_identity LIMIT 2").fetchall()!=[(1,identity)]:
                return False,"EVIDENCE_JOURNAL_IDENTITY_MISMATCH"
            expected=(sequence,identity,challenge,receipt_sha256,request_sha256,expected_global_sha256)
            if db.execute("SELECT * FROM main.rio_v163_evidence WHERE sequence=?",(sequence,)).fetchone()!=expected:
                return False,"EVIDENCE_JOURNAL_MISSING_OR_DIVERGENT"
            if db.execute("SELECT receipt_sha256 FROM main.rio_v124_consumed WHERE challenge=?",(challenge,)).fetchone()!=(receipt_sha256,):
                return False,"EVIDENCE_JOURNAL_CONSUMPTION_DIVERGENCE"
            row=db.execute("SELECT request_sha256,request_json FROM main.rio_v130_publications WHERE sequence=?",(sequence,)).fetchone()
            if row is None or row[0]!=request_sha256:
                return False,"EVIDENCE_JOURNAL_PUBLICATION_DIVERGENCE"
            intent=json.loads(row[1])
            if (_digest(intent)!=request_sha256 or _canonical(intent).decode()!=row[1]
                or intent["history"][-1]!={"sequence":sequence,"challenge":challenge,
                                           "receipt_sha256":receipt_sha256}):
                return False,"EVIDENCE_JOURNAL_PUBLICATION_DIVERGENCE"
            return True,"VERIFIED_LOCAL_EVIDENCE_JOURNAL_HOLD"
        finally:
            db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError,RecursionError):
        return False,"INVALID_EVIDENCE_JOURNAL"

def execution_permitted(*args,**kwargs):
    return False
