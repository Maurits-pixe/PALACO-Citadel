"""Read-only historical checkpoint chain; fixed rosters and external pins.

One checkpoint per ledger entry. Historical heads are reconstructed from
the verified ledger receipts in the same transaction. No execution rights,
freshness oracle, rotation protocol or external publication is provided.
"""
import json
import sqlite3
from visitcard_v266_anchor_ledger import _history, TABLE, ERRORS, ZERO, MAX_RECORDS
from visitcard_v268_anchor_ledger_checkpoint import subject as checkpoint_subject
from visitcard_v256_snapshot_admission import _pin
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V270-ANCHOR-CHECKPOINT-SUCCESSION\x00"
SCOPE="RIO-VISITCARD-V27.0-ANCHOR-CHECKPOINT-SUCCESSION"

def subject(*,identity,head,transition_keys,checkpoint_keys,previous_checkpoint_sha256):
    p=checkpoint_subject(identity=identity,head=head,transition_keys=transition_keys,
        checkpoint_keys=checkpoint_keys)
    if not _pin(previous_checkpoint_sha256) or (p["sequence"]==1)!=(previous_checkpoint_sha256==ZERO):
        raise ValueError("invalid checkpoint predecessor")
    return dict(p,scope=SCOPE,previous_checkpoint_sha256=previous_checkpoint_sha256)

def verify_in_transaction(*,db,identity,transition_keys,expected_transition_roster_sha256,
        checkpoint_keys,expected_checkpoint_roster_sha256,checkpoints,
        expected_history_sha256,expected_end_sha256,minimum_sequence,
        trusted_checkpoint_sha256,reserved_names,reserved_public_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_CHECKPOINT_CHAIN_RUNTIME"
        if (not all(_pin(p) for p in (identity,expected_transition_roster_sha256,
                expected_checkpoint_roster_sha256,expected_history_sha256,
                expected_end_sha256,trusted_checkpoint_sha256))
            or type(minimum_sequence) is not int or not 1<=minimum_sequence<=MAX_RECORDS
            or type(checkpoints) is not list or not 1<=len(checkpoints)<=MAX_RECORDS):
            return False,"INVALID_CHECKPOINT_CHAIN"
        if (roster(transition_keys)!=expected_transition_roster_sha256
            or roster(checkpoint_keys)!=expected_checkpoint_roster_sha256):
            return False,"CHECKPOINT_CHAIN_ROSTER_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"INVALID_CHECKPOINT_CHAIN_RESERVED_ROSTER"
        if (set(checkpoint_keys)&(names|set(transition_keys))
            or set(checkpoint_keys.values())&(keys|set(transition_keys.values()))):
            return False,"CHECKPOINT_CHAIN_WITNESS_REUSE"
        entries,head=_history(db,identity,transition_keys,expected_transition_roster_sha256)
        if len(entries)<minimum_sequence:
            return False,"CHECKPOINT_CHAIN_ROLLBACK"
        if len(checkpoints)!=len(entries):
            return False,"CHECKPOINT_CHAIN_LENGTH_DIVERGENCE"
        rows=db.execute("SELECT seq,CASE WHEN length(receipt)<=16384 THEN receipt ELSE NULL END"
            " FROM main."+TABLE+" ORDER BY seq LIMIT ?",(MAX_RECORDS+1,)).fetchall()
        if len(rows)!=len(entries):
            return False,"CHECKPOINT_CHAIN_SOURCE_DIVERGENCE"
        previous=ZERO
        pins=[]
        for i,(row,entry,env) in enumerate(zip(rows,entries,checkpoints),1):
            seq,raw=row
            if seq!=i or type(raw) is not bytes:
                return False,"CHECKPOINT_CHAIN_SOURCE_DIVERGENCE"
            import hashlib
            if hashlib.sha256(raw).hexdigest()!=entry["receipt_pin"]:
                return False,"CHECKPOINT_CHAIN_SOURCE_DIVERGENCE"
            p=json.loads(raw)["payload"]
            historical_head=(i,p["current_count"],p["current_sha256"],
                entry["entry_pin"],_digest(entries[:i]))
            expected=subject(identity=identity,head=historical_head,
                transition_keys=transition_keys,checkpoint_keys=checkpoint_keys,
                previous_checkpoint_sha256=previous)
            pin=_digest(env)
            verify_envelope(env,pin,checkpoint_keys,DOMAIN,expected)
            pins.append(pin)
            previous=pin
        if _digest(checkpoints)!=expected_history_sha256 or previous!=expected_end_sha256:
            return False,"CHECKPOINT_CHAIN_ANCHOR_DIVERGENCE"
        if pins[minimum_sequence-1]!=trusted_checkpoint_sha256:
            return False,"CHECKPOINT_CHAIN_TRUSTED_PREFIX_DIVERGENCE"
        return True,"VERIFIED_HISTORICAL_CHECKPOINT_CHAIN_HOLD"
    except ERRORS:
        return False,"INVALID_CHECKPOINT_CHAIN"

def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_CHECKPOINT_CHAIN_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except ERRORS:
        return False,"INVALID_CHECKPOINT_CHAIN"
    finally:
        if db.in_transaction:
            db.rollback()

def execution_permitted(*args,**kwargs):
    return False
