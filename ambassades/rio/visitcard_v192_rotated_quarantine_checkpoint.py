"""Verify generation-bound quarantine checkpoints after witness rotation.

Trust inputs must be retained independently. Historical signatures do not
confer current authority. No issuance, release or production authorization.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v190_quarantine_succession import verify_succession, decoded
from visitcard_v186_quarantine_checkpoint import validate_history
from visitcard_v182_recovery_quarantine import _read, GENESIS
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V192-ROTATED-QUARANTINE-CHECKPOINT\x00"
SCOPE="RIO-VISITCARD-V19.2-ROTATED-QUARANTINE-CHECKPOINT"

def subject(*,identity,marker_pin,history,generation,succession_prefix,witness_keys):
    validate_history(identity,history)
    if (not _hex(marker_pin) or type(generation) is not int
        or type(succession_prefix) is not list or generation!=len(succession_prefix)
        or not 0<=generation<=256):
        raise ValueError("invalid checkpoint generation")
    return dict(version=1,scope=SCOPE,registry_identity=identity,
        marker_sha256=marker_pin,generation=generation,
        succession_history_sha256=_digest(succession_prefix),
        count=len(history),history_sha256=_digest(history),
        end_sha256=history[-1]["entry_sha256"] if history else GENESIS,
        roster_sha256=roster(witness_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,marker_pin,succession_config,
        history,previous_history,checkpoint,expected_checkpoint_sha256,
        previous_checkpoint,expected_previous_sha256,previous_generation,
        reserved_names=(),reserved_public_keys=()):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"ROTATED_QUARANTINE_RUNTIME_INVALID"
        if type(succession_config) is not dict or set(succession_config)!={
            "initial_keys","expected_initial_roster_sha256","history","previous_history",
            "expected_history_sha256","expected_previous_history_sha256",
            "expected_current_roster_sha256"}:
            return False,"QUARANTINE_SUCCESSION_REQUIRED"
        result=verify_succession(identity=identity,marker_pin=marker_pin,**succession_config)
        if result!=(True,"VERIFIED_QUARANTINE_WITNESS_SUCCESSION_HOLD"):
            return result
        lineage=succession_config["history"]
        groups=[succession_config["initial_keys"]]+[
            decoded(event["incoming"]["payload"]["new_roster"]) for event in lineage]
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(
                type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"QUARANTINE_RESERVED_ROSTER_INVALID"
        for group in groups:
            if names&set(group) or keys&set(group.values()):
                return False,"QUARANTINE_HISTORICAL_WITNESS_REUSE"
        current_generation=len(lineage)
        if (type(previous_generation) is not int
            or not len(succession_config["previous_history"])<=previous_generation<=current_generation):
            return False,"QUARANTINE_CHECKPOINT_GENERATION_DIVERGENCE"
        validate_history(identity,previous_history)
        validate_history(identity,history)
        if history[:len(previous_history)]!=previous_history:
            return False,"QUARANTINE_CHECKPOINT_PREFIX_DIVERGENCE"
        old=subject(identity=identity,marker_pin=marker_pin,history=previous_history,
            generation=previous_generation,succession_prefix=lineage[:previous_generation],
            witness_keys=groups[previous_generation])
        new=subject(identity=identity,marker_pin=marker_pin,history=history,
            generation=current_generation,succession_prefix=lineage,witness_keys=groups[-1])
        verify_envelope(previous_checkpoint,expected_previous_sha256,
            groups[previous_generation],DOMAIN,old)
        verify_envelope(checkpoint,expected_checkpoint_sha256,groups[-1],DOMAIN,new)
        if _read(db,identity)!=history:
            return False,"QUARANTINE_CHECKPOINT_LOCAL_DIVERGENCE"
        return True,("VERIFIED_ROTATED_QUARANTINED_HOLD" if history
                     else "VERIFIED_ROTATED_EMPTY_QUARANTINE_HOLD")
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_ROTATED_QUARANTINE_CHECKPOINT"

def inspect(*,db,**config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"ROTATED_QUARANTINE_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return verify_in_transaction(db=db,**config)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_ROTATED_QUARANTINE_CHECKPOINT"

def execution_permitted(*args,**kwargs):
    return False
