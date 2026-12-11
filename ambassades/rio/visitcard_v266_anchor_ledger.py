"""Append-only signed transition ledger candidate with atomic derived head.

Requires stable caller-owned inputs, dedicated SQLite connection and external
ledger/roster pins. No migration of older registries. No execution authority.
Fixed roster; all historical signatures are rechecked against current roster.
"""
import sqlite3
import hashlib
import json
from cryptography.exceptions import InvalidSignature
from visitcard_v260_anchor_registry import GENESIS
from visitcard_v256_snapshot_admission import _pin, MAX_RECORDS
from visitcard_v262_signed_anchor_transition import subject, DOMAIN, inspect as verify_transition
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_witness_enrollment import _canonical
from visitcard_v74_trusted_time import _digest

TABLE="rio_v266_anchor_ledger"
HEAD="rio_v266_anchor_head"
ZERO="0"*64
EMPTY=_digest([])
MAX_RECEIPT=16384
ERRORS=(sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
        RuntimeError,OverflowError,RecursionError,InvalidSignature)

def _runtime(db,identity):
    return type(db) is sqlite3.Connection and not db.in_transaction and _pin(identity)

def _history(db,identity,keys,roster_pin):
    if not db.in_transaction or not _pin(roster_pin) or roster(keys)!=roster_pin:
        raise ValueError("invalid ledger runtime or roster")
    rows=db.execute("SELECT seq,identity,previous_entry,receipt_pin,"
        " CASE WHEN length(receipt)<=16384 THEN receipt ELSE NULL END,entry_pin"
        " FROM main."+TABLE+" ORDER BY seq LIMIT ?",(MAX_RECORDS+1,)).fetchall()
    if len(rows)>MAX_RECORDS:
        raise ValueError("ledger capacity")
    entries=[]
    count,pin,end=0,GENESIS,ZERO
    for seq,i,prev,rpin,raw,epin in rows:
        if (type(seq) is not int or seq!=len(entries)+1 or i!=identity or prev!=end
            or not _pin(rpin) or not _pin(epin) or type(raw) is not bytes
            or not 1<=len(raw)<=MAX_RECEIPT or hashlib.sha256(raw).hexdigest()!=rpin):
            raise ValueError("invalid ledger row")
        env=json.loads(raw)
        if _canonical(env)!=raw:
            raise ValueError("noncanonical receipt")
        p=env["payload"]
        expected=subject(identity=identity,previous_count=count,previous_sha256=pin,
            current_count=p["current_count"],current_sha256=p["current_sha256"],witness_keys=keys)
        verify_envelope(env,rpin,keys,DOMAIN,expected)
        item=dict(seq=seq,identity=identity,previous_entry=prev,receipt_pin=rpin)
        if _digest(item)!=epin:
            raise ValueError("ledger entry divergence")
        entries.append(dict(item,entry_pin=epin))
        count,pin,end=p["current_count"],p["current_sha256"],epin
    head=(len(entries),count,pin,end,_digest(entries))
    stored=db.execute("SELECT seq,minimum_count,pin,end_pin,history_pin FROM main."+HEAD+
        " WHERE singleton=1 AND identity=?",(identity,)).fetchall()
    if stored!=[head]:
        raise ValueError("ledger head divergence")
    return entries,head

def initialize(*,db,identity,witness_keys,expected_roster_sha256):
    if not _runtime(db,identity):
        return False,"INVALID_ANCHOR_LEDGER_RUNTIME"
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 257),identity TEXT NOT NULL,"
            " previous_entry TEXT NOT NULL,receipt_pin TEXT NOT NULL UNIQUE,"
            " receipt BLOB NOT NULL CHECK(length(receipt) BETWEEN 1 AND 16384),entry_pin TEXT NOT NULL UNIQUE)")
        db.execute("CREATE TABLE IF NOT EXISTS main."+HEAD+
            " (singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL,"
            " seq INTEGER NOT NULL,minimum_count INTEGER NOT NULL,pin TEXT NOT NULL,"
            " end_pin TEXT NOT NULL,history_pin TEXT NOT NULL)")
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v266_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'append only'); END")
        db.execute("INSERT INTO main."+HEAD+" VALUES(1,?,0,0,?,?,?) ON CONFLICT(singleton) DO NOTHING",
            (identity,GENESIS,ZERO,EMPTY))
        _history(db,identity,witness_keys,expected_roster_sha256)
        db.commit()
        return True,"ANCHOR_LEDGER_INITIALIZED_HOLD"
    except ERRORS:
        return False,"INVALID_ANCHOR_LEDGER"
    finally:
        if db.in_transaction:
            db.rollback()

def advance(*,db,identity,snapshot,previous_count,previous_sha256,current_count,current_sha256,
        transition,expected_transition_sha256,witness_keys,expected_roster_sha256,
        reserved_names,reserved_public_keys,expected_history_sha256,expected_end_sha256,
        expected_next_history_sha256,expected_next_end_sha256):
    if not _runtime(db,identity):
        return False,"INVALID_ANCHOR_LEDGER_RUNTIME"
    try:
        if not all(_pin(p) for p in (expected_history_sha256,expected_end_sha256,
                expected_next_history_sha256,expected_next_end_sha256)):
            return False,"INVALID_ANCHOR_LEDGER"
        db.execute("BEGIN IMMEDIATE")
        entries,before=_history(db,identity,witness_keys,expected_roster_sha256)
        if before[1:]!=(previous_count,previous_sha256,expected_end_sha256,expected_history_sha256):
            return False,"ANCHOR_LEDGER_PREDECESSOR_DIVERGENCE"
        if len(entries)>=MAX_RECORDS:
            return False,"ANCHOR_LEDGER_CAPACITY"
        result=verify_transition(identity=identity,snapshot=snapshot,
            previous_count=previous_count,previous_sha256=previous_sha256,
            current_count=current_count,current_sha256=current_sha256,
            transition=transition,expected_transition_sha256=expected_transition_sha256,
            witness_keys=witness_keys,expected_roster_sha256=expected_roster_sha256,
            reserved_names=reserved_names,reserved_public_keys=reserved_public_keys)
        if result!=(True,"VERIFIED_SIGNED_ANCHOR_TRANSITION_HOLD"):
            return result
        raw=_canonical(transition)
        if not 1<=len(raw)<=MAX_RECEIPT or hashlib.sha256(raw).hexdigest()!=expected_transition_sha256:
            return False,"ANCHOR_LEDGER_RECEIPT_DIVERGENCE"
        item=dict(seq=len(entries)+1,identity=identity,previous_entry=expected_end_sha256,
            receipt_pin=expected_transition_sha256)
        end=_digest(item)
        history=_digest(entries+[dict(item,entry_pin=end)])
        if (history,end)!=(expected_next_history_sha256,expected_next_end_sha256):
            return False,"ANCHOR_LEDGER_SUCCESSOR_DIVERGENCE"
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?,?,?,?)",
            (item["seq"],identity,expected_end_sha256,expected_transition_sha256,raw,end))
        after=(item["seq"],current_count,current_sha256,end,history)
        cursor=db.execute("UPDATE main."+HEAD+" SET seq=?,minimum_count=?,pin=?,end_pin=?,history_pin=?"
            " WHERE singleton=1 AND identity=? AND seq=? AND minimum_count=? AND pin=? AND end_pin=? AND history_pin=?",
            (*after,identity,*before))
        if cursor.rowcount!=1 or _history(db,identity,witness_keys,expected_roster_sha256)[1]!=after:
            return False,"ANCHOR_LEDGER_READBACK_DIVERGENCE"
        db.commit()
        return True,"ANCHOR_LEDGER_ADVANCED_HOLD"
    except ERRORS:
        return False,"INVALID_ANCHOR_LEDGER"
    finally:
        if db.in_transaction:
            db.rollback()

def execution_permitted(*args,**kwargs):
    return False
