"""Independent publication receipt verification for rotated anchor checkpoints.

Read-only candidate. Receipt signatures do not establish actual delivery,
durability, organizational independence or freshness. External pins and
stable caller-owned evidence are required.
"""
import sqlite3
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v274_rotated_checkpoint_chain import verify_in_transaction as verify_checkpoint
from visitcard_v266_anchor_ledger import MAX_RECORDS, ZERO, ERRORS
from visitcard_v256_snapshot_admission import _pin
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V276-ROTATED-CHECKPOINT-PUBLICATION\x00"
SCOPE="RIO-VISITCARD-V27.6-ROTATED-CHECKPOINT-PUBLICATION"

def subject(*,identity,sequence,checkpoint,previous_receipt_sha256,publication_keys):
    if (not _pin(identity) or not _pin(previous_receipt_sha256)
        or type(sequence) is not int or not 1<=sequence<=MAX_RECORDS
        or (sequence==1)!=(previous_receipt_sha256==ZERO)):
        raise ValueError("invalid publication subject")
    p=checkpoint["payload"]
    fields=("anchor_sha256","history_sha256","end_sha256","succession_history_sha256",
        "transition_roster_sha256","checkpoint_roster_sha256")
    if (p["registry_identity"]!=identity or type(p["sequence"]) is not int
        or p["sequence"]!=sequence or not all(_pin(p[k]) for k in fields)):
        raise ValueError("invalid checkpoint binding")
    return dict({k:p[k] for k in fields},version=1,scope=SCOPE,
        registry_identity=identity,sequence=sequence,checkpoint_sha256=_digest(checkpoint),
        previous_receipt_sha256=previous_receipt_sha256,
        publication_roster_sha256=roster(publication_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,transition_keys,expected_transition_roster_sha256,
        checkpoint_config,receipts,expected_receipts_sha256,expected_end_receipt_sha256,
        minimum_sequence,trusted_receipt_sha256,publication_keys,
        expected_publication_roster_sha256,reserved_names,reserved_public_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_ROTATED_PUBLICATION_RUNTIME"
        if not all(_pin(p) for p in (identity,expected_transition_roster_sha256,
                expected_receipts_sha256,expected_end_receipt_sha256,trusted_receipt_sha256,
                expected_publication_roster_sha256)):
            return False,"INVALID_ROTATED_PUBLICATION"
        if (roster(transition_keys)!=expected_transition_roster_sha256
            or roster(publication_keys)!=expected_publication_roster_sha256):
            return False,"ROTATED_PUBLICATION_ROSTER_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"INVALID_ROTATED_PUBLICATION_RESERVED_ROSTER"
        if (set(publication_keys)&(names|set(transition_keys))
            or set(publication_keys.values())&(keys|set(transition_keys.values()))):
            return False,"ROTATED_PUBLICATION_WITNESS_REUSE"
        fields={"succession_config","checkpoints","expected_history_sha256",
            "expected_end_sha256","minimum_sequence","trusted_checkpoint_sha256"}
        if type(checkpoint_config) is not dict or set(checkpoint_config)!=fields:
            return False,"ROTATED_PUBLICATION_SOURCE_REQUIRED"
        result=verify_checkpoint(db=db,identity=identity,transition_keys=transition_keys,
            expected_transition_roster_sha256=expected_transition_roster_sha256,
            reserved_names=names|set(publication_keys),
            reserved_public_keys=keys|set(publication_keys.values()),**checkpoint_config)
        if result!=(True,"VERIFIED_HISTORICAL_ROTATED_CHECKPOINT_CHAIN_HOLD"):
            return result
        chain=checkpoint_config["checkpoints"]
        if (type(minimum_sequence) is not int
            or not checkpoint_config["minimum_sequence"]<=minimum_sequence<=MAX_RECORDS
            or len(chain)<minimum_sequence):
            return False,"ROTATED_PUBLICATION_ROLLBACK"
        if type(receipts) is not list or len(receipts)!=len(chain):
            return False,"ROTATED_PUBLICATION_LENGTH_DIVERGENCE"
        previous=ZERO
        pins=[]
        for i,(receipt,cp) in enumerate(zip(receipts,chain),1):
            expected=subject(identity=identity,sequence=i,checkpoint=cp,
                previous_receipt_sha256=previous,publication_keys=publication_keys)
            pin=_digest(receipt)
            verify_envelope(receipt,pin,publication_keys,DOMAIN,expected)
            pins.append(pin)
            previous=pin
        if _digest(receipts)!=expected_receipts_sha256 or previous!=expected_end_receipt_sha256:
            return False,"ROTATED_PUBLICATION_ANCHOR_DIVERGENCE"
        if pins[minimum_sequence-1]!=trusted_receipt_sha256:
            return False,"ROTATED_PUBLICATION_TRUSTED_PREFIX_DIVERGENCE"
        return True,"VERIFIED_ROTATED_CHECKPOINT_PUBLICATION_INFORMATIONAL_HOLD"
    except ERRORS:
        return False,"INVALID_ROTATED_PUBLICATION"

def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_ROTATED_PUBLICATION_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except ERRORS:
        return False,"INVALID_ROTATED_PUBLICATION"
    finally:
        if db.in_transaction:
            db.rollback()

def execution_permitted(*args,**kwargs):
    return False
