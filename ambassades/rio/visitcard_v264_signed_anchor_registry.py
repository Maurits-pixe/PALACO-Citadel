"""Separate authenticated CAS registry candidate, not an execution gate.

Dedicated connection, stable caller-owned evidence and independently trusted
pins are required. The v260 unsigned registry is not migrated or disabled.
Local storage is not a defense against privileged database replacement.
"""
import sqlite3
from visitcard_v260_anchor_registry import GENESIS, _valid
from visitcard_v256_snapshot_admission import _pin
from visitcard_v262_signed_anchor_transition import inspect as verify_transition
from visitcard_witness_enrollment import _canonical
from visitcard_v74_trusted_time import _digest

TABLE="rio_v264_signed_anchor"
GENESIS_TRANSITION="0"*64

def _read(db,identity):
    rows=db.execute("SELECT identity,minimum_count,pin,transition_pin,receipt FROM main."+TABLE+" LIMIT 2").fetchall()
    if len(rows)!=1:
        raise ValueError("invalid registry cardinality")
    i,n,p,t,r=rows[0]
    if i!=identity or not _valid(n,p) or not _pin(t) or type(r) is not bytes:
        raise ValueError("invalid registry state")
    if n==0:
        if t!=GENESIS_TRANSITION or r!=b"":
            raise ValueError("invalid genesis receipt")
    else:
        import hashlib
        if not r or len(r)>16384 or hashlib.sha256(r).hexdigest()!=t:
            raise ValueError("invalid transition receipt")
    return n,p,t,r

def initialize(*,db,identity):
    if type(db) is not sqlite3.Connection or db.in_transaction or not _pin(identity):
        return False,"INVALID_SIGNED_ANCHOR_RUNTIME"
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity TEXT NOT NULL,"
            " minimum_count INTEGER NOT NULL CHECK(minimum_count BETWEEN 0 AND 257),"
            " pin TEXT NOT NULL, transition_pin TEXT NOT NULL, receipt BLOB NOT NULL)")
        db.execute("INSERT INTO main."+TABLE+" VALUES(1,?,0,?,?,?) ON CONFLICT(singleton) DO NOTHING",
            (identity,GENESIS,GENESIS_TRANSITION,b""))
        _read(db,identity)
        db.commit()
        return True,"SIGNED_ANCHOR_INITIALIZED_HOLD"
    except (sqlite3.Error,ValueError,TypeError):
        return False,"INVALID_SIGNED_ANCHOR_REGISTRY"
    finally:
        if db.in_transaction:
            db.rollback()

def advance(*,db,identity,snapshot,previous_count,previous_sha256,
        previous_transition_sha256,current_count,current_sha256,transition,
        expected_transition_sha256,witness_keys,expected_roster_sha256,
        reserved_names,reserved_public_keys):
    if type(db) is not sqlite3.Connection or db.in_transaction or not _pin(identity):
        return False,"INVALID_SIGNED_ANCHOR_RUNTIME"
    try:
        if not _valid(previous_count,previous_sha256) or not _pin(previous_transition_sha256):
            return False,"INVALID_SIGNED_ANCHOR_REGISTRY"
        db.execute("BEGIN IMMEDIATE")
        before=_read(db,identity)
        if before[:3]!=(previous_count,previous_sha256,previous_transition_sha256):
            return False,"SIGNED_ANCHOR_PREDECESSOR_DIVERGENCE"
        result=verify_transition(identity=identity,snapshot=snapshot,
            previous_count=previous_count,previous_sha256=previous_sha256,
            current_count=current_count,current_sha256=current_sha256,
            transition=transition,expected_transition_sha256=expected_transition_sha256,
            witness_keys=witness_keys,expected_roster_sha256=expected_roster_sha256,
            reserved_names=reserved_names,reserved_public_keys=reserved_public_keys)
        if result!=(True,"VERIFIED_SIGNED_ANCHOR_TRANSITION_HOLD"):
            return result
        receipt=_canonical(transition)
        if len(receipt)>16384 or _digest(transition)!=expected_transition_sha256:
            return False,"SIGNED_ANCHOR_RECEIPT_DIVERGENCE"
        cursor=db.execute("UPDATE main."+TABLE+
            " SET minimum_count=?,pin=?,transition_pin=?,receipt=?"
            " WHERE singleton=1 AND identity=? AND minimum_count=? AND pin=? AND transition_pin=? AND receipt=?",
            (current_count,current_sha256,expected_transition_sha256,receipt,
             identity,*before))
        if cursor.rowcount!=1 or _read(db,identity)!=(current_count,current_sha256,expected_transition_sha256,receipt):
            return False,"SIGNED_ANCHOR_CAS_DIVERGENCE"
        db.commit()
        return True,"SIGNED_ANCHOR_ADVANCED_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,RuntimeError,IndexError,OverflowError,RecursionError):
        return False,"INVALID_SIGNED_ANCHOR_REGISTRY"
    finally:
        if db.in_transaction:
            db.rollback()

def execution_permitted(*args,**kwargs):
    return False
