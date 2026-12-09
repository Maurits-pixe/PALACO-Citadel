"""Independent signed publication receipts for rotated publication registry checkpoints.

Read-only verification, not network publication or authorization. All pins
must be provisioned independently of the untrusted evidence bundle.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v237_rotated_publication_registry_checkpoint import verify_in_transaction as verify_checkpoint
from visitcard_v228_publication_custody_registry import MAX_RECORDS, GENESIS
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V241-REGISTRY-CHECKPOINT-PUBLICATION\x00"
SCOPE="RIO-VISITCARD-V24.1-REGISTRY-CHECKPOINT-PUBLICATION"

def subject(*,identity,marker_pin,generation,checkpoint,previous_receipt_pin,publication_keys):
    if (not all(_hex(v) for v in (identity,marker_pin,previous_receipt_pin))
        or type(generation) is not int or not 0<=generation<MAX_RECORDS
        or (generation==0)!=(previous_receipt_pin==GENESIS)):
        raise ValueError("invalid publication subject")
    p=checkpoint["payload"]
    if (p["registry_identity"]!=identity or p["marker_sha256"]!=marker_pin
        or type(p["generation"]) is not int or p["generation"]!=generation
        or not all(_hex(p[k]) for k in ("history_sha256","end_sha256","succession_history_sha256"))):
        raise ValueError("invalid checkpoint binding")
    return dict(version=1,scope=SCOPE,registry_identity=identity,marker_sha256=marker_pin,
        generation=generation,checkpoint_sha256=_digest(checkpoint),
        history_sha256=p["history_sha256"],end_sha256=p["end_sha256"],
        succession_history_sha256=p["succession_history_sha256"],
        previous_receipt_sha256=previous_receipt_pin,
        publication_roster_sha256=roster(publication_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,marker_pin,checkpoint_config,receipts,
        expected_receipts_sha256,trusted_receipt_sha256,minimum_count,
        publication_keys,expected_publication_roster_sha256,reserved_names,reserved_public_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_RUNTIME_INVALID"
        if not all(_hex(v) for v in (identity,marker_pin,expected_receipts_sha256,
                trusted_receipt_sha256,expected_publication_roster_sha256)):
            return False,"INVALID_REGISTRY_CHECKPOINT_PUBLICATION"
        if roster(publication_keys)!=expected_publication_roster_sha256:
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_ROSTER_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(
                type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_RESERVED_ROSTER_INVALID"
        if set(publication_keys)&names or set(publication_keys.values())&keys:
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_WITNESS_REUSE"
        if type(checkpoint_config) is not dict or set(checkpoint_config)!={
            "checkpoints","succession_config","expected_history_sha256","expected_end_sha256",
            "expected_checkpoint_sha256","trusted_checkpoint_sha256","minimum_count"}:
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_SOURCE_REQUIRED"
        result=verify_checkpoint(db=db,identity=identity,marker_pin=marker_pin,
            reserved_names=names|set(publication_keys),
            reserved_public_keys=keys|set(publication_keys.values()),**checkpoint_config)
        if result!=(True,"VERIFIED_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_HOLD"):
            return result
        chain=checkpoint_config["checkpoints"]
        if (type(minimum_count) is not int or not checkpoint_config["minimum_count"]<=minimum_count<=MAX_RECORDS
            or len(chain)<minimum_count):
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_ROLLBACK"
        if type(receipts) is not list or len(receipts)!=len(chain):
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_CHAIN_INVALID"
        previous=GENESIS
        for g,(receipt,cp) in enumerate(zip(receipts,chain)):
            expected=subject(identity=identity,marker_pin=marker_pin,generation=g,
                checkpoint=cp,previous_receipt_pin=previous,publication_keys=publication_keys)
            pin=_digest(receipt)
            verify_envelope(receipt,pin,publication_keys,DOMAIN,expected)
            previous=pin
        if _digest(receipts)!=expected_receipts_sha256:
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_HISTORY_DIVERGENCE"
        if _digest(receipts[minimum_count-1])!=trusted_receipt_sha256:
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_TRUSTED_PREFIX_DIVERGENCE"
        return True,"VERIFIED_REGISTRY_CHECKPOINT_PUBLICATION_INFORMATIONAL_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_REGISTRY_CHECKPOINT_PUBLICATION"

def inspect(*,db,**config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"REGISTRY_CHECKPOINT_PUBLICATION_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return verify_in_transaction(db=db,**config)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_REGISTRY_CHECKPOINT_PUBLICATION"

def execution_permitted(*args,**kwargs):
    return False
