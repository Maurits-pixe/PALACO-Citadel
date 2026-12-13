"""Persistent quarantine registry. Reconciliation never releases quarantine.

An independently retained history pin is required to detect local rollback.
No production authorization, automatic release or external custody is provided.
"""
import sqlite3
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest
from visitcard_v180_recovery_authority import verify_recovery_in_transaction

MAX_RECORDS=4096
TABLE="rio_v182_recovery_quarantine"
FIELDS=("sequence","identity","incident_sha256","recovery_sha256","previous_sha256","entry_sha256")
GENESIS="0"*64

def _read(db,identity):
    if not _hex(identity):
        raise ValueError("invalid registry identity")
    if db.execute("SELECT singleton,identity FROM main.rio_v124_identity LIMIT 2").fetchall()!=[(1,identity)]:
        raise ValueError("registry identity mismatch")
    if db.execute("SELECT type FROM main.sqlite_schema WHERE name=?",(TABLE,)).fetchall()!=[("table",)]:
        raise ValueError("quarantine register missing")
    rows=db.execute("SELECT sequence,identity,incident_sha256,recovery_sha256,previous_sha256,entry_sha256 FROM main.rio_v182_recovery_quarantine ORDER BY sequence LIMIT ?",(MAX_RECORDS+1,)).fetchall()
    if len(rows)>MAX_RECORDS:
        raise ValueError("quarantine capacity exceeded")
    history=[]
    previous=GENESIS
    incidents=set()
    for seq,row in enumerate(rows,1):
        item=dict(zip(FIELDS,row))
        if (type(item["sequence"]) is not int or item["sequence"]!=seq
            or item["identity"]!=identity or not all(_hex(item[k]) for k in FIELDS[1:])
            or item["previous_sha256"]!=previous or item["incident_sha256"] in incidents):
            raise ValueError("quarantine lineage invalid")
        expected=_digest({k:item[k] for k in FIELDS[:-1]})
        if item["entry_sha256"]!=expected:
            raise ValueError("quarantine entry mismatch")
        incidents.add(item["incident_sha256"])
        history.append(item)
        previous=expected
    return history

def initialize(db,*,identity):
    """Explicit local setup, never a proof that a registry was not rolled back."""
    if type(db) is not sqlite3.Connection or db.in_transaction or not _hex(identity):
        raise ValueError("invalid initialization runtime")
    db.execute("BEGIN IMMEDIATE")
    try:
        if db.execute("SELECT singleton,identity FROM main.rio_v124_identity LIMIT 2").fetchall()!=[(1,identity)]:
            raise ValueError("registry identity mismatch")
        db.execute("""CREATE TABLE IF NOT EXISTS main.rio_v182_recovery_quarantine(
            sequence INTEGER PRIMARY KEY,identity TEXT NOT NULL,
            incident_sha256 TEXT NOT NULL UNIQUE,recovery_sha256 TEXT NOT NULL,
            previous_sha256 TEXT NOT NULL,entry_sha256 TEXT NOT NULL UNIQUE)""")
        db.execute("""CREATE TRIGGER IF NOT EXISTS main.rio_v182_no_update
            BEFORE UPDATE ON rio_v182_recovery_quarantine
            BEGIN SELECT RAISE(ABORT,'immutable recovery quarantine'); END""")
        db.execute("""CREATE TRIGGER IF NOT EXISTS main.rio_v182_no_delete
            BEFORE DELETE ON rio_v182_recovery_quarantine
            BEGIN SELECT RAISE(ABORT,'immutable recovery quarantine'); END""")
        _read(db,identity)
        db.commit()
    finally:
        if db.in_transaction:
            db.rollback()

def record_reconciled_incident(*,db,expected_history_sha256,**recovery_config):
    """Record reconciled incident without granting release or write access."""
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction or not _hex(expected_history_sha256):
            return False,"INVALID_QUARANTINE_RUNTIME"
        db.execute("BEGIN IMMEDIATE")
        try:
            identity=recovery_config["identity"]
            history=_read(db,identity)
            if _digest(history)!=expected_history_sha256:
                return False,"QUARANTINE_HISTORY_PIN_MISMATCH"
            result=verify_recovery_in_transaction(db=db,**recovery_config)
            if result!=(True,"VERIFIED_RECOVERY_DECISION_INFORMATIONAL_HOLD"):
                return result
            incident=recovery_config["incident_pin"]
            recovery_pin=recovery_config["expected_recovery_sha256"]
            for row in history:
                if row["incident_sha256"]==incident:
                    if row["recovery_sha256"]==recovery_pin:
                        return True,"INCIDENT_ALREADY_RECONCILED_QUARANTINED_HOLD"
                    return False,"CONFLICTING_RECOVERY_DECISION"
            if len(history)>=MAX_RECORDS:
                return False,"QUARANTINE_CAPACITY_EXHAUSTED"
            item=dict(sequence=len(history)+1,identity=identity,
                incident_sha256=incident,recovery_sha256=recovery_pin,
                previous_sha256=history[-1]["entry_sha256"] if history else GENESIS)
            item["entry_sha256"]=_digest(item)
            db.execute("INSERT INTO main.rio_v182_recovery_quarantine VALUES (?,?,?,?,?,?)",
                tuple(item[k] for k in FIELDS))
            if _read(db,identity)!=history+[item]:
                return False,"QUARANTINE_READBACK_DIVERGENCE"
            db.commit()
            return True,"RECOVERY_RECORDED_QUARANTINED_HOLD"
        finally:
            if db.in_transaction:
                db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError):
        return False,"INVALID_RECOVERY_QUARANTINE"

def inspect(*,db,identity,expected_history_sha256):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction or not _hex(expected_history_sha256):
            return False,"INVALID_QUARANTINE_RUNTIME"
        db.execute("BEGIN")
        try:
            history=_read(db,identity)
            if _digest(history)!=expected_history_sha256:
                return False,"QUARANTINE_HISTORY_PIN_MISMATCH"
            return True,"VERIFIED_QUARANTINED_HOLD" if history else "VERIFIED_EMPTY_QUARANTINE_HOLD"
        finally:
            db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError):
        return False,"INVALID_RECOVERY_QUARANTINE"

def execution_permitted(*args,**kwargs):
    return False
