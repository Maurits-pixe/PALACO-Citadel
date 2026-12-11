"""Local durable monotonic anchor registry. Draft, not execution authority.

External current and predecessor pins remain mandatory. A restored database
and simultaneously restored external pins cannot be detected locally.
Use a dedicated caller-owned SQLite connection, no active transaction.
"""
import sqlite3
from visitcard_v258_snapshot_continuity import inspect as verify_continuity
from visitcard_v256_snapshot_admission import _pin, MAX_RECORDS
from visitcard_v74_trusted_time import _digest

TABLE="rio_v260_snapshot_anchor"
GENESIS=_digest([])

def _valid(count,pin):
    return type(count) is int and 0<=count<=MAX_RECORDS and _pin(pin) and (count!=0 or pin==GENESIS)

def _read(db,identity):
    rows=db.execute("SELECT identity,minimum_count,pin FROM main."+TABLE+" LIMIT 2").fetchall()
    if len(rows)!=1 or rows[0][0]!=identity or not _valid(rows[0][1],rows[0][2]):
        raise ValueError("invalid anchor registry")
    return rows[0][1],rows[0][2]

def initialize(*,db,identity):
    if type(db) is not sqlite3.Connection or db.in_transaction or not _pin(identity):
        return False,"INVALID_ANCHOR_REGISTRY_RUNTIME"
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity TEXT NOT NULL,"
            " minimum_count INTEGER NOT NULL CHECK(minimum_count BETWEEN 0 AND 257), pin TEXT NOT NULL)")
        db.execute("INSERT INTO main."+TABLE+" VALUES(1,?,0,?) ON CONFLICT(singleton) DO NOTHING",(identity,GENESIS))
        _read(db,identity)
        db.commit()
        return True,"ANCHOR_REGISTRY_INITIALIZED_HOLD"
    except (sqlite3.Error,ValueError,TypeError):
        return False,"INVALID_ANCHOR_REGISTRY"
    finally:
        if db.in_transaction:
            db.rollback()

def advance(*,db,identity,snapshot,expected_previous_count,expected_previous_sha256,
        expected_count,expected_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction or not _pin(identity):
        return False,"INVALID_ANCHOR_REGISTRY_RUNTIME"
    try:
        if not _valid(expected_previous_count,expected_previous_sha256) or not _valid(expected_count,expected_sha256):
            return False,"INVALID_ANCHOR_REGISTRY"
        db.execute("BEGIN IMMEDIATE")
        if _read(db,identity)!=(expected_previous_count,expected_previous_sha256):
            return False,"ANCHOR_REGISTRY_PREDECESSOR_DIVERGENCE"
        result=verify_continuity(snapshot=snapshot,expected_count=expected_count,
            expected_sha256=expected_sha256,minimum_count=expected_previous_count,
            trusted_prefix_sha256=expected_previous_sha256)
        if result!=(True,"VERIFIED_HISTORICAL_SNAPSHOT_CONTINUITY_HOLD"):
            return result
        if expected_count==expected_previous_count:
            db.rollback()
            return True,"ANCHOR_REGISTRY_ALREADY_CURRENT_HOLD"
        cursor=db.execute("UPDATE main."+TABLE+" SET minimum_count=?,pin=?"
            " WHERE singleton=1 AND identity=? AND minimum_count=? AND pin=?",
            (expected_count,expected_sha256,identity,expected_previous_count,expected_previous_sha256))
        if cursor.rowcount!=1 or _read(db,identity)!=(expected_count,expected_sha256):
            return False,"ANCHOR_REGISTRY_CAS_DIVERGENCE"
        db.commit()
        return True,"ANCHOR_REGISTRY_ADVANCED_HOLD"
    except (sqlite3.Error,ValueError,TypeError,RuntimeError,IndexError):
        return False,"INVALID_ANCHOR_REGISTRY"
    finally:
        if db.in_transaction:
            db.rollback()

def execution_permitted(*args,**kwargs):
    return False
