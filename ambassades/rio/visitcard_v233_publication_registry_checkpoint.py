"""Verify signed registry checkpoints against externally retained pins.

Fixed independent checkpoint roster. Historical pins and minimum count must
come from trusted external custody. No freshness service or execution grant.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v228_publication_custody_registry import read_history, MAX_RECORDS, GENESIS
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V233-PUBLICATION-REGISTRY-CHECKPOINT\x00"
SCOPE="RIO-VISITCARD-V23.3-PUBLICATION-REGISTRY-CHECKPOINT"

def subject(*,identity,marker_pin,history,previous_checkpoint_pin,witness_keys):
    if (not all(_hex(v) for v in (identity,marker_pin,previous_checkpoint_pin))
        or type(history) is not list or not 1<=len(history)<=MAX_RECORDS
        or (len(history)==1 and previous_checkpoint_pin!=GENESIS)
        or (len(history)>1 and previous_checkpoint_pin==GENESIS)):
        raise ValueError("invalid checkpoint subject")
    if any(type(row) is not dict or row.get("identity")!=identity
           or row.get("marker_sha256")!=marker_pin or type(row.get("generation")) is not int
           or row["generation"]!=i or not _hex(row.get("entry_sha256"))
           for i,row in enumerate(history)):
        raise ValueError("invalid checkpoint history")
    return dict(version=1,scope=SCOPE,registry_identity=identity,
        marker_sha256=marker_pin,generation=len(history)-1,count=len(history),history_sha256=_digest(history),
        end_sha256=history[-1]["entry_sha256"],
        previous_checkpoint_sha256=previous_checkpoint_pin,
        roster_sha256=roster(witness_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,marker_pin,checkpoints,
        expected_history_sha256,expected_end_sha256,expected_checkpoint_sha256,
        trusted_checkpoint_sha256,minimum_count,witness_keys,
        expected_roster_sha256,reserved_names,reserved_public_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_RUNTIME_INVALID"
        if not all(_hex(v) for v in (identity,marker_pin,expected_history_sha256,
                expected_end_sha256,expected_checkpoint_sha256,trusted_checkpoint_sha256,
                expected_roster_sha256)):
            return False,"INVALID_PUBLICATION_REGISTRY_CHECKPOINT"
        if roster(witness_keys)!=expected_roster_sha256:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_ROSTER_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(
                type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_RESERVED_ROSTER_INVALID"
        if names&set(witness_keys) or keys&set(witness_keys.values()):
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_WITNESS_REUSE"
        history=read_history(db,identity)
        if (type(minimum_count) is not int or not 1<=minimum_count<=MAX_RECORDS
            or len(history)<minimum_count):
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_ROLLBACK"
        if (_digest(history)!=expected_history_sha256
            or history[-1]["entry_sha256"]!=expected_end_sha256):
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_REGISTRY_DIVERGENCE"
        if type(checkpoints) is not list or len(checkpoints)!=len(history):
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_INVALID"
        previous=GENESIS
        for index,env in enumerate(checkpoints,1):
            expected=subject(identity=identity,marker_pin=marker_pin,
                history=history[:index],previous_checkpoint_pin=previous,
                witness_keys=witness_keys)
            pin=_digest(env)
            verify_envelope(env,pin,witness_keys,DOMAIN,expected)
            previous=pin
        if previous!=expected_checkpoint_sha256:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_CURRENT_PIN_DIVERGENCE"
        if _digest(checkpoints[minimum_count-1])!=trusted_checkpoint_sha256:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE"
        return True,"VERIFIED_SIGNED_PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_PUBLICATION_REGISTRY_CHECKPOINT"

def inspect(*,db,**config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return verify_in_transaction(db=db,**config)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_PUBLICATION_REGISTRY_CHECKPOINT"

def execution_permitted(*args,**kwargs):
    return False
