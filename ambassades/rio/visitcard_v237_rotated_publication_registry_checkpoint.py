"""Verify historical publication custody registry checkpoints under their generation-specific rosters.

Exactly one checkpoint per custody entry and one full witness rotation per
successive entry. Historical signatures remain evidence, never authority.
External minimum and prefix pins must be independently retained.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v228_publication_custody_registry import read_history, MAX_RECORDS, GENESIS
from visitcard_v235_publication_registry_succession import verify_succession, decoded
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V237-ROTATED-PUBLICATION-REGISTRY-CHECKPOINT\x00"
SCOPE="RIO-VISITCARD-V23.7-ROTATED-PUBLICATION-REGISTRY-CHECKPOINT"

def subject(*,identity,marker_pin,history,succession_prefix,previous_checkpoint_pin,witness_keys):
    if (not all(_hex(v) for v in (identity,marker_pin,previous_checkpoint_pin))
        or type(history) is not list or not 1<=len(history)<=MAX_RECORDS
        or type(succession_prefix) is not list or len(succession_prefix)!=len(history)-1
        or (len(history)==1)!=(previous_checkpoint_pin==GENESIS)):
        raise ValueError("invalid rotated checkpoint subject")
    if any(type(row) is not dict or row.get("identity")!=identity
           or row.get("marker_sha256")!=marker_pin
           or type(row.get("generation")) is not int or row["generation"]!=i
           for i,row in enumerate(history)):
        raise ValueError("invalid registry prefix")
    if not _hex(history[-1]["entry_sha256"]):
        raise ValueError("invalid registry end")
    return dict(version=1,scope=SCOPE,registry_identity=identity,
        marker_sha256=marker_pin,generation=len(succession_prefix),count=len(history),
        history_sha256=_digest(history),end_sha256=history[-1]["entry_sha256"],
        succession_history_sha256=_digest(succession_prefix),
        previous_checkpoint_sha256=previous_checkpoint_pin,
        roster_sha256=roster(witness_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,marker_pin,checkpoints,succession_config,
        expected_history_sha256,expected_end_sha256,expected_checkpoint_sha256,
        trusted_checkpoint_sha256,minimum_count,reserved_names,reserved_public_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_RUNTIME_INVALID"
        if not all(_hex(v) for v in (identity,marker_pin,expected_history_sha256,
                expected_end_sha256,expected_checkpoint_sha256,trusted_checkpoint_sha256)):
            return False,"INVALID_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT"
        if type(succession_config) is not dict or set(succession_config)!={
            "initial_keys","expected_initial_roster_sha256","history","previous_history",
            "expected_history_sha256","expected_previous_history_sha256",
            "expected_current_roster_sha256"}:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_REQUIRED"
        history=read_history(db,identity)
        if (type(minimum_count) is not int or not 1<=minimum_count<=MAX_RECORDS
            or len(history)<minimum_count):
            return False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_ROLLBACK"
        if (_digest(history)!=expected_history_sha256
            or history[-1]["entry_sha256"]!=expected_end_sha256):
            return False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_REGISTRY_DIVERGENCE"
        result=verify_succession(identity=identity,marker_pin=marker_pin,
            reserved_names=reserved_names,reserved_public_keys=reserved_public_keys,
            **succession_config)
        if result!=(True,"VERIFIED_PUBLICATION_REGISTRY_CHECKPOINT_WITNESS_SUCCESSION_HOLD"):
            return result
        succession=succession_config["history"]
        if (len(succession)!=len(history)-1
            or len(succession_config["previous_history"])<minimum_count-1):
            return False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_GENERATION_DIVERGENCE"
        if type(checkpoints) is not list or len(checkpoints)!=len(history):
            return False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_INVALID"
        groups=[succession_config["initial_keys"]]+[
            decoded(event["incoming"]["payload"]["new_roster"]) for event in succession]
        previous=GENESIS
        for index,env in enumerate(checkpoints,1):
            expected=subject(identity=identity,marker_pin=marker_pin,
                history=history[:index],succession_prefix=succession[:index-1],
                previous_checkpoint_pin=previous,witness_keys=groups[index-1])
            pin=_digest(env)
            verify_envelope(env,pin,groups[index-1],DOMAIN,expected)
            previous=pin
        if previous!=expected_checkpoint_sha256:
            return False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CURRENT_PIN_DIVERGENCE"
        if _digest(checkpoints[minimum_count-1])!=trusted_checkpoint_sha256:
            return False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE"
        return True,"VERIFIED_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT"

def inspect(*,db,**config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return verify_in_transaction(db=db,**config)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT"

def execution_permitted(*args,**kwargs):
    return False
