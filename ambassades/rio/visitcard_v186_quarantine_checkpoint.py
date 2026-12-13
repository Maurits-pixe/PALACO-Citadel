"""Read-only signed quarantine checkpoints; never release quarantine.

External custody must supply fresh independent pins and trusted witness keys.
A fixed roster is used; rotation and freshness are separate requirements.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v182_recovery_quarantine import _read, FIELDS, GENESIS, MAX_RECORDS

DOMAIN=b"PALACO-RIO-V186-QUARANTINE-CHECKPOINT\x00"
SCOPE="RIO-VISITCARD-V18.6-QUARANTINE-CHECKPOINT"

def validate_history(identity,history):
    if not _hex(identity) or type(history) is not list or len(history)>MAX_RECORDS:
        raise ValueError("invalid quarantine history")
    previous=GENESIS
    incidents=set()
    for seq,row in enumerate(history,1):
        if (type(row) is not dict or set(row)!=set(FIELDS)
            or type(row["sequence"]) is not int or row["sequence"]!=seq
            or row["identity"]!=identity
            or not all(_hex(row[k]) for k in FIELDS[1:])
            or row["previous_sha256"]!=previous
            or row["incident_sha256"] in incidents
            or row["entry_sha256"]!=_digest({k:row[k] for k in FIELDS[:-1]})):
            raise ValueError("invalid quarantine lineage")
        incidents.add(row["incident_sha256"])
        previous=row["entry_sha256"]

def subject(identity,marker_pin,history,witness_keys):
    validate_history(identity,history)
    if not _hex(marker_pin):
        raise ValueError("invalid marker pin")
    return dict(version=1,scope=SCOPE,registry_identity=identity,
        marker_sha256=marker_pin,count=len(history),history_sha256=_digest(history),
        end_sha256=history[-1]["entry_sha256"] if history else GENESIS,
        roster_sha256=roster(witness_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,marker_pin,history,previous_history,
        checkpoint,expected_checkpoint_sha256,previous_checkpoint,
        expected_previous_sha256,witness_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"QUARANTINE_CHECKPOINT_RUNTIME_INVALID"
        old=subject(identity,marker_pin,previous_history,witness_keys)
        new=subject(identity,marker_pin,history,witness_keys)
        if len(previous_history)>len(history) or history[:len(previous_history)]!=previous_history:
            return False,"QUARANTINE_CHECKPOINT_PREFIX_DIVERGENCE"
        verify_envelope(previous_checkpoint,expected_previous_sha256,witness_keys,DOMAIN,old)
        verify_envelope(checkpoint,expected_checkpoint_sha256,witness_keys,DOMAIN,new)
        if _read(db,identity)!=history:
            return False,"QUARANTINE_CHECKPOINT_LOCAL_DIVERGENCE"
        return True,("VERIFIED_SIGNED_QUARANTINED_HOLD" if history
                     else "VERIFIED_SIGNED_EMPTY_QUARANTINE_HOLD")
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_QUARANTINE_CHECKPOINT"

def inspect(*,db,**config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"QUARANTINE_CHECKPOINT_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return verify_in_transaction(db=db,**config)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_QUARANTINE_CHECKPOINT"

def execution_permitted(*args,**kwargs):
    return False
