"""Local SQLite incident custody. External pins remain mandatory.

No automatic initialization of missing history, no execution authority.
The caller owns connection setup and durable external pin publication.
"""
import json
import sqlite3
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v117_snapshot_conflicts import verify_conflict_ledger, MAX_CONFLICTS

MAX_RECORD_BYTES=65536
SCHEMA="""CREATE TABLE rio_v119_incidents (
 sequence INTEGER PRIMARY KEY CHECK(sequence>0),
 record_json TEXT NOT NULL,
 record_sha256 TEXT NOT NULL UNIQUE
)"""

def initialize(db):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid connection")
    db.execute(SCHEMA)
    db.commit()

def _read(db):
    rows=db.execute("SELECT sequence,record_json,record_sha256 FROM rio_v119_incidents ORDER BY sequence LIMIT ?",(MAX_CONFLICTS+1,)).fetchall()
    if len(rows)>MAX_CONFLICTS:
        raise ValueError("incident budget exceeded")
    ledger=[]
    for i,(sequence,body,pin) in enumerate(rows,1):
        if sequence!=i or type(body) is not str or len(body.encode())>MAX_RECORD_BYTES:
            raise ValueError("invalid stored record")
        record=json.loads(body)
        if _canonical(record)!=body.encode() or _digest(record)!=pin:
            raise ValueError("stored record integrity invalid")
        ledger.append(record)
    return ledger

def _verify(ledger,previous,previous_pin,pin,succession):
    return verify_conflict_ledger(snapshot_succession=succession,
        ledger=ledger,previous_ledger=previous,
        pinned_previous_sha256=previous_pin,pinned_ledger_sha256=pin)

def inspect_registry(db,*,snapshot_succession,previous_ledger,
                     pinned_previous_sha256,pinned_ledger_sha256):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"INVALID_INCIDENT_RUNTIME"
        db.execute("BEGIN")
        try:
            ledger=_read(db)
            return _verify(ledger,previous_ledger,pinned_previous_sha256,
                           pinned_ledger_sha256,snapshot_succession)
        finally:
            db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
        return False,"INVALID_INCIDENT_REGISTRY"

def append_incident(db,*,record,snapshot_succession,expected_current_sha256,
                    expected_next_sha256):
    """CAS append with complete cryptographic replay inside a writer transaction.

    A successful append records quarantine, never release authorization.
    """
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"INVALID_INCIDENT_RUNTIME"
        db.execute("BEGIN IMMEDIATE")
        try:
            old=_read(db)
            if _digest(old)!=expected_current_sha256:
                return False,"INCIDENT_CAS_MISMATCH"
            body=_canonical(record)
            if len(body)>MAX_RECORD_BYTES or len(old)>=MAX_CONFLICTS:
                return False,"INCIDENT_BUDGET_EXCEEDED"
            new=old+[record]
            verdict=_verify(new,old,expected_current_sha256,
                            expected_next_sha256,snapshot_succession)
            if verdict!=(False,"AUTHENTIC_SNAPSHOT_CONFLICT_QUARANTINED"):
                return False,verdict[1]
            db.execute("INSERT INTO rio_v119_incidents(sequence,record_json,record_sha256) VALUES (?,?,?)",
                       (len(new),body.decode(),_digest(record)))
            if _read(db)!=new:
                return False,"INCIDENT_READBACK_MISMATCH"
            db.commit()
            return True,"INCIDENT_COMMITTED_QUARANTINE_HOLD"
        finally:
            if db.in_transaction:
                db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
        return False,"INCIDENT_TRANSACTION_FAILED"

def execution_permitted(*args,**kwargs):
    return False
