"""Verify independent publication receipts for quarantine witness succession.

Pins and publication keys must be supplied from trusted external custody.
This module does not publish, persist receipts, establish freshness or authorize
execution. Publication receipts never release quarantine.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v190_quarantine_succession import decoded, MAX_ROTATIONS
from visitcard_v192_rotated_quarantine_checkpoint import verify_in_transaction as verify_checkpoint
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V196-SUCCESSION-PUBLICATION\x00"
SCOPE="RIO-VISITCARD-V19.6-SUCCESSION-PUBLICATION"
GENESIS="0"*64

def subject(*,identity,marker_pin,generation,succession_prefix,
        checkpoint_pin,previous_receipt_pin,publication_keys):
    if (not all(_hex(v) for v in (identity,marker_pin,checkpoint_pin,previous_receipt_pin))
        or type(generation) is not int or not 0<=generation<=MAX_ROTATIONS
        or type(succession_prefix) is not list or len(succession_prefix)!=generation):
        raise ValueError("invalid publication subject")
    if generation==0 and previous_receipt_pin!=GENESIS:
        raise ValueError("invalid genesis publication")
    return dict(version=1,scope=SCOPE,registry_identity=identity,
        marker_sha256=marker_pin,generation=generation,
        succession_history_sha256=_digest(succession_prefix),
        checkpoint_sha256=checkpoint_pin,previous_receipt_sha256=previous_receipt_pin,
        publication_roster_sha256=roster(publication_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,marker_pin,checkpoint_config,
        receipts,expected_receipts_sha256,previous_receipts,
        expected_previous_receipts_sha256,publication_keys,
        expected_publication_roster_sha256,reserved_names=(),reserved_public_keys=()):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"SUCCESSION_PUBLICATION_RUNTIME_INVALID"
        if roster(publication_keys)!=expected_publication_roster_sha256:
            return False,"SUCCESSION_PUBLICATION_ROSTER_DIVERGENCE"
        if type(checkpoint_config) is not dict or set(checkpoint_config)!={
            "succession_config","history","previous_history","checkpoint",
            "expected_checkpoint_sha256","previous_checkpoint","expected_previous_sha256",
            "previous_generation"}:
            return False,"SUCCESSION_PUBLICATION_CHECKPOINT_REQUIRED"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(
                type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"SUCCESSION_PUBLICATION_RESERVED_ROSTER_INVALID"
        if names&set(publication_keys) or keys&set(publication_keys.values()):
            return False,"SUCCESSION_PUBLICATION_WITNESS_REUSE"
        result=verify_checkpoint(db=db,identity=identity,marker_pin=marker_pin,
            reserved_names=names|set(publication_keys),
            reserved_public_keys=keys|set(publication_keys.values()),**checkpoint_config)
        if result not in ((True,"VERIFIED_ROTATED_QUARANTINED_HOLD"),
                          (True,"VERIFIED_ROTATED_EMPTY_QUARANTINE_HOLD")):
            return result
        lineage=checkpoint_config["succession_config"]["history"]
        if (type(receipts) is not list or type(previous_receipts) is not list
            or len(receipts)!=len(lineage)+1 or len(previous_receipts)>len(receipts)
            or len(previous_receipts)<len(checkpoint_config["succession_config"]["previous_history"])+1):
            return False,"SUCCESSION_PUBLICATION_HISTORY_INVALID"
        if receipts[:len(previous_receipts)]!=previous_receipts:
            return False,"SUCCESSION_PUBLICATION_PREFIX_DIVERGENCE"
        previous_pin=GENESIS
        for generation,receipt in enumerate(receipts):
            p=receipt["payload"]
            expected=subject(identity=identity,marker_pin=marker_pin,generation=generation,
                succession_prefix=lineage[:generation],checkpoint_pin=p["checkpoint_sha256"],
                previous_receipt_pin=previous_pin,publication_keys=publication_keys)
            verify_envelope(receipt,_digest(receipt),publication_keys,DOMAIN,expected)
            previous_pin=_digest(receipt)
        if (_digest(receipts)!=expected_receipts_sha256
            or _digest(previous_receipts)!=expected_previous_receipts_sha256):
            return False,"SUCCESSION_PUBLICATION_HISTORY_PIN_DIVERGENCE"
        if (receipts[-1]["payload"]["checkpoint_sha256"]!=checkpoint_config["expected_checkpoint_sha256"]
            or receipts[checkpoint_config["previous_generation"]]["payload"]["checkpoint_sha256"]
                !=checkpoint_config["expected_previous_sha256"]):
            return False,"SUCCESSION_PUBLICATION_CHECKPOINT_DIVERGENCE"
        return True,"VERIFIED_SUCCESSION_PUBLICATION_INFORMATIONAL_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_SUCCESSION_PUBLICATION"

def inspect(*,db,**config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"SUCCESSION_PUBLICATION_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return verify_in_transaction(db=db,**config)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_SUCCESSION_PUBLICATION"

def execution_permitted(*args,**kwargs):
    return False
