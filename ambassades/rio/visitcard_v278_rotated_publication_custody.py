"""Dual independent custody attestations over rotated checkpoint publication.

Read-only candidate: signatures attest claims, not actual storage or delivery.
Requires stable caller evidence and independently provisioned trust pins.
No execution authority or organizational independence claim.
"""
import sqlite3
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v276_rotated_checkpoint_publication import verify_in_transaction as verify_publication
from visitcard_v266_anchor_ledger import MAX_RECORDS, ERRORS
from visitcard_v256_snapshot_admission import _pin
from visitcard_v74_trusted_time import _digest

DOMAIN_A=b"PALACO-RIO-V278-ROTATED-PUBLICATION-CUSTODY-A\x00"
DOMAIN_B=b"PALACO-RIO-V278-ROTATED-PUBLICATION-CUSTODY-B\x00"
SCOPE="RIO-VISITCARD-V27.8-ROTATED-PUBLICATION-CUSTODY"

def subject(*,identity,receipts,checkpoints,observer,observer_keys):
    if (not _pin(identity) or type(observer) is not str or observer not in ("A","B")
        or type(receipts) is not list or type(checkpoints) is not list
        or not 1<=len(receipts)==len(checkpoints)<=MAX_RECORDS):
        raise ValueError("invalid custody subject")
    p=receipts[-1]["payload"]
    cp=checkpoints[-1]["payload"]
    fields=("anchor_sha256","history_sha256","end_sha256","succession_history_sha256",
        "transition_roster_sha256","checkpoint_roster_sha256")
    if (p["registry_identity"]!=identity or cp["registry_identity"]!=identity
        or p["checkpoint_sha256"]!=_digest(checkpoints[-1])
        or type(p["sequence"]) is not int or p["sequence"]!=len(receipts)
        or type(cp["sequence"]) is not int or cp["sequence"]!=len(checkpoints)
        or any(p[k]!=cp[k] or not _pin(p[k]) for k in fields)
        or not _pin(p["publication_roster_sha256"])):
        raise ValueError("invalid custody binding")
    return dict({k:p[k] for k in fields},version=1,scope=SCOPE,
        registry_identity=identity,observer=observer,count=len(receipts),
        publication_history_sha256=_digest(receipts),publication_end_sha256=_digest(receipts[-1]),
        checkpoint_history_sha256=_digest(checkpoints),checkpoint_end_sha256=_digest(checkpoints[-1]),
        publication_roster_sha256=p["publication_roster_sha256"],
        observer_roster_sha256=roster(observer_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,transition_keys,expected_transition_roster_sha256,
        publication_config,observer_a,observer_b,expected_a_sha256,expected_b_sha256,
        keys_a,keys_b,expected_roster_a_sha256,expected_roster_b_sha256,
        reserved_names,reserved_public_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_ROTATED_CUSTODY_RUNTIME"
        if not all(_pin(p) for p in (identity,expected_transition_roster_sha256,
                expected_a_sha256,expected_b_sha256,expected_roster_a_sha256,
                expected_roster_b_sha256)):
            return False,"INVALID_ROTATED_CUSTODY"
        if (roster(transition_keys)!=expected_transition_roster_sha256
            or roster(keys_a)!=expected_roster_a_sha256 or roster(keys_b)!=expected_roster_b_sha256):
            return False,"ROTATED_CUSTODY_ROSTER_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"INVALID_ROTATED_CUSTODY_RESERVED_ROSTER"
        if (set(keys_a)&set(keys_b) or set(keys_a.values())&set(keys_b.values())
            or (set(keys_a)|set(keys_b))&(names|set(transition_keys))
            or (set(keys_a.values())|set(keys_b.values()))&(keys|set(transition_keys.values()))):
            return False,"ROTATED_CUSTODY_WITNESS_REUSE"
        fields={"checkpoint_config","receipts","expected_receipts_sha256",
            "expected_end_receipt_sha256","minimum_sequence","trusted_receipt_sha256",
            "publication_keys","expected_publication_roster_sha256"}
        if type(publication_config) is not dict or set(publication_config)!=fields:
            return False,"ROTATED_CUSTODY_SOURCE_REQUIRED"
        result=verify_publication(db=db,identity=identity,transition_keys=transition_keys,
            expected_transition_roster_sha256=expected_transition_roster_sha256,
            reserved_names=names|set(keys_a)|set(keys_b),
            reserved_public_keys=keys|set(keys_a.values())|set(keys_b.values()),
            **publication_config)
        if result!=(True,"VERIFIED_ROTATED_CHECKPOINT_PUBLICATION_INFORMATIONAL_HOLD"):
            return result
        common=dict(identity=identity,receipts=publication_config["receipts"],
            checkpoints=publication_config["checkpoint_config"]["checkpoints"])
        verify_envelope(observer_a,expected_a_sha256,keys_a,DOMAIN_A,
            subject(**common,observer="A",observer_keys=keys_a))
        verify_envelope(observer_b,expected_b_sha256,keys_b,DOMAIN_B,
            subject(**common,observer="B",observer_keys=keys_b))
        return True,"VERIFIED_DUAL_ROTATED_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD"
    except ERRORS:
        return False,"INVALID_ROTATED_CUSTODY"

def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_ROTATED_CUSTODY_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except ERRORS:
        return False,"INVALID_ROTATED_CUSTODY"
    finally:
        if db.in_transaction:
            db.rollback()

def execution_permitted(*args,**kwargs):
    return False
