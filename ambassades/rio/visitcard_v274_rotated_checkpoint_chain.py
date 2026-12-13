"""Rotated historical checkpoint chain; externally pinned succession and ledger.
One rotation per subsequent checkpoint. Stable caller-owned inputs required.
No external publication, wall-clock freshness or execution authority.
"""
import json
import sqlite3
from visitcard_v266_anchor_ledger import _history, TABLE, ERRORS, ZERO, MAX_RECORDS
from visitcard_v268_anchor_ledger_checkpoint import subject as checkpoint_subject
from visitcard_v256_snapshot_admission import _pin
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v74_trusted_time import _digest
from visitcard_v272_checkpoint_witness_succession import verify_succession, decoded
from visitcard_v266_anchor_ledger import EMPTY

DOMAIN=b"PALACO-RIO-V274-ROTATED-ANCHOR-CHECKPOINT-CHAIN\x00"
SCOPE="RIO-VISITCARD-V27.4-ROTATED-ANCHOR-CHECKPOINT-CHAIN"

def subject(*,identity,head,transition_keys,checkpoint_keys,previous_checkpoint_sha256,succession_prefix):
    p=checkpoint_subject(identity=identity,head=head,transition_keys=transition_keys,
        checkpoint_keys=checkpoint_keys)
    if not _pin(previous_checkpoint_sha256) or (p["sequence"]==1)!=(previous_checkpoint_sha256==ZERO):
        raise ValueError("invalid checkpoint predecessor")
    if type(succession_prefix) is not list or len(succession_prefix)!=p['sequence']-1:
        raise ValueError('invalid succession prefix')
    return dict(p,scope=SCOPE,previous_checkpoint_sha256=previous_checkpoint_sha256,
        succession_history_sha256=_digest(succession_prefix))

def verify_in_transaction(*,db,identity,transition_keys,expected_transition_roster_sha256,
        succession_config,checkpoints,
        expected_history_sha256,expected_end_sha256,minimum_sequence,
        trusted_checkpoint_sha256,reserved_names,reserved_public_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_ROTATED_CHECKPOINT_CHAIN_RUNTIME"
        if (not all(_pin(p) for p in (identity,expected_transition_roster_sha256,
                expected_history_sha256,
                expected_end_sha256,trusted_checkpoint_sha256))
            or type(minimum_sequence) is not int or not 1<=minimum_sequence<=MAX_RECORDS
            or type(checkpoints) is not list or not 1<=len(checkpoints)<=MAX_RECORDS):
            return False,"INVALID_ROTATED_CHECKPOINT_CHAIN"
        if roster(transition_keys)!=expected_transition_roster_sha256:
            return False,"ROTATED_CHECKPOINT_CHAIN_ROSTER_DIVERGENCE"
        fields={"initial_keys","expected_initial_roster_sha256","history","previous_history",
            "expected_history_sha256","expected_previous_history_sha256","expected_current_roster_sha256"}
        if type(succession_config) is not dict or set(succession_config)!=fields:
            return False,"ROTATED_CHECKPOINT_CHAIN_SUCCESSION_REQUIRED"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"INVALID_ROTATED_CHECKPOINT_CHAIN_RESERVED_ROSTER"
        entries,head=_history(db,identity,transition_keys,expected_transition_roster_sha256)
        if len(entries)<minimum_sequence:
            return False,"ROTATED_CHECKPOINT_CHAIN_ROLLBACK"
        if len(checkpoints)!=len(entries):
            return False,"ROTATED_CHECKPOINT_CHAIN_LENGTH_DIVERGENCE"
        result=verify_succession(identity=identity,ledger_genesis_pin=EMPTY,
            **succession_config,reserved_names=names|set(transition_keys),
            reserved_public_keys=keys|set(transition_keys.values()))
        if result!=(True,"VERIFIED_ANCHOR_LEDGER_CHECKPOINT_WITNESS_SUCCESSION_HOLD"):
            return result
        history=succession_config["history"]
        if len(history)!=len(entries)-1 or len(succession_config["previous_history"])<minimum_sequence-1:
            return False,"ROTATED_CHECKPOINT_CHAIN_GENERATION_DIVERGENCE"
        rosters=[succession_config["initial_keys"]]+[decoded(e["incoming"]["payload"]["new_roster"]) for e in history]
        rows=db.execute("SELECT seq,CASE WHEN length(receipt)<=16384 THEN receipt ELSE NULL END"
            " FROM main."+TABLE+" ORDER BY seq LIMIT ?",(MAX_RECORDS+1,)).fetchall()
        if len(rows)!=len(entries):
            return False,"ROTATED_CHECKPOINT_CHAIN_SOURCE_DIVERGENCE"
        previous=ZERO
        pins=[]
        for i,(row,entry,env) in enumerate(zip(rows,entries,checkpoints),1):
            seq,raw=row
            if seq!=i or type(raw) is not bytes:
                return False,"ROTATED_CHECKPOINT_CHAIN_SOURCE_DIVERGENCE"
            import hashlib
            if hashlib.sha256(raw).hexdigest()!=entry["receipt_pin"]:
                return False,"ROTATED_CHECKPOINT_CHAIN_SOURCE_DIVERGENCE"
            p=json.loads(raw)["payload"]
            historical_head=(i,p["current_count"],p["current_sha256"],
                entry["entry_pin"],_digest(entries[:i]))
            expected=subject(identity=identity,head=historical_head,
                transition_keys=transition_keys,checkpoint_keys=rosters[i-1],
                previous_checkpoint_sha256=previous,succession_prefix=history[:i-1])
            pin=_digest(env)
            verify_envelope(env,pin,rosters[i-1],DOMAIN,expected)
            pins.append(pin)
            previous=pin
        if _digest(checkpoints)!=expected_history_sha256 or previous!=expected_end_sha256:
            return False,"ROTATED_CHECKPOINT_CHAIN_ANCHOR_DIVERGENCE"
        if pins[minimum_sequence-1]!=trusted_checkpoint_sha256:
            return False,"ROTATED_CHECKPOINT_CHAIN_TRUSTED_PREFIX_DIVERGENCE"
        return True,"VERIFIED_HISTORICAL_ROTATED_CHECKPOINT_CHAIN_HOLD"
    except ERRORS:
        return False,"INVALID_ROTATED_CHECKPOINT_CHAIN"

def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_ROTATED_CHECKPOINT_CHAIN_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except ERRORS:
        return False,"INVALID_ROTATED_CHECKPOINT_CHAIN"
    finally:
        if db.in_transaction:
            db.rollback()

def execution_permitted(*args,**kwargs):
    return False
