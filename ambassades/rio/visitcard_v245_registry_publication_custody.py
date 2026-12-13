"""Dual observer attestations over independently verified registry checkpoint publication.

No network publication, organizational independence claim or execution authority.
Pins and reserved rosters must be supplied by an independent trust channel.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v241_registry_checkpoint_publication import verify_in_transaction as verify_publication
from visitcard_v126_consumption_highwater import _hex
from visitcard_v228_publication_custody_registry import MAX_RECORDS
from visitcard_v74_trusted_time import _digest

DOMAIN_A=b"PALACO-RIO-V245-REGISTRY-PUBLICATION-CUSTODY-A\x00"
DOMAIN_B=b"PALACO-RIO-V245-REGISTRY-PUBLICATION-CUSTODY-B\x00"
SCOPE="RIO-VISITCARD-V24.5-REGISTRY-PUBLICATION-CUSTODY"

def subject(*,identity,marker_pin,receipts,checkpoints,observer,observer_keys):
    if (not all(_hex(v) for v in (identity,marker_pin))
        or type(observer) is not str or observer not in ("A","B")
        or type(receipts) is not list or type(checkpoints) is not list
        or not 1<=len(receipts)==len(checkpoints)<=MAX_RECORDS):
        raise ValueError("invalid observer subject")
    p=receipts[-1]["payload"]
    cp=checkpoints[-1]["payload"]
    if (p["registry_identity"]!=identity or p["marker_sha256"]!=marker_pin
        or cp["registry_identity"]!=identity or cp["marker_sha256"]!=marker_pin
        or p["checkpoint_sha256"]!=_digest(checkpoints[-1])
        or type(p["generation"]) is not int or p["generation"]!=len(receipts)-1
        or any(p[k]!=cp[k] or not _hex(p[k]) for k in
            ("history_sha256","end_sha256","succession_history_sha256"))):
        raise ValueError("invalid observation binding")
    return dict(version=1,scope=SCOPE,registry_identity=identity,marker_sha256=marker_pin,
        observer=observer,count=len(receipts),publication_history_sha256=_digest(receipts),
        publication_end_sha256=_digest(receipts[-1]),checkpoint_history_sha256=_digest(checkpoints),
        checkpoint_end_sha256=_digest(checkpoints[-1]),history_sha256=p["history_sha256"],
        end_sha256=p["end_sha256"],succession_history_sha256=p["succession_history_sha256"],
        observer_roster_sha256=roster(observer_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,marker_pin,publication_config,observer_a,observer_b,
        expected_a_sha256,expected_b_sha256,keys_a,keys_b,expected_roster_a_sha256,
        expected_roster_b_sha256,reserved_names,reserved_public_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"REGISTRY_PUBLICATION_CUSTODY_RUNTIME_INVALID"
        if not all(_hex(v) for v in (identity,marker_pin,expected_a_sha256,expected_b_sha256,
                expected_roster_a_sha256,expected_roster_b_sha256)):
            return False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"
        if roster(keys_a)!=expected_roster_a_sha256 or roster(keys_b)!=expected_roster_b_sha256:
            return False,"REGISTRY_PUBLICATION_CUSTODY_ROSTER_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(
                type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"REGISTRY_PUBLICATION_CUSTODY_RESERVED_ROSTER_INVALID"
        if (set(keys_a)&set(keys_b) or set(keys_a.values())&set(keys_b.values())
            or (set(keys_a)|set(keys_b))&names
            or (set(keys_a.values())|set(keys_b.values()))&keys):
            return False,"REGISTRY_PUBLICATION_CUSTODY_WITNESS_REUSE"
        if type(publication_config) is not dict or set(publication_config)!={
            "checkpoint_config","receipts","expected_receipts_sha256","trusted_receipt_sha256",
            "minimum_count","publication_keys","expected_publication_roster_sha256"}:
            return False,"REGISTRY_PUBLICATION_CUSTODY_SOURCE_REQUIRED"
        result=verify_publication(db=db,identity=identity,marker_pin=marker_pin,
            reserved_names=names|set(keys_a)|set(keys_b),
            reserved_public_keys=keys|set(keys_a.values())|set(keys_b.values()),
            **publication_config)
        if result!=(True,"VERIFIED_REGISTRY_CHECKPOINT_PUBLICATION_INFORMATIONAL_HOLD"):
            return result
        common=dict(identity=identity,marker_pin=marker_pin,
            receipts=publication_config["receipts"],
            checkpoints=publication_config["checkpoint_config"]["checkpoints"])
        verify_envelope(observer_a,expected_a_sha256,keys_a,DOMAIN_A,
            subject(**common,observer="A",observer_keys=keys_a))
        verify_envelope(observer_b,expected_b_sha256,keys_b,DOMAIN_B,
            subject(**common,observer="B",observer_keys=keys_b))
        return True,"VERIFIED_DUAL_REGISTRY_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"

def inspect(*,db,**config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"REGISTRY_PUBLICATION_CUSTODY_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return verify_in_transaction(db=db,**config)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"

def execution_permitted(*args,**kwargs):
    return False
