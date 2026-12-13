"""Verify two independently pinned external custody observations.

No network retrieval, external persistence, freshness oracle or execution
authority. Caller must independently provision both observer rosters and pins.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v196_succession_publication import verify_in_transaction as verify_publication
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest

DOMAIN_A=b"PALACO-RIO-V200-EXTERNAL-CUSTODY-A\x00"
DOMAIN_B=b"PALACO-RIO-V200-EXTERNAL-CUSTODY-B\x00"
SCOPE="RIO-VISITCARD-V20.0-EXTERNAL-CUSTODY"

def subject(*,identity,marker_pin,generation,succession_pin,publication_pin,
        checkpoint_pin,observer,observer_keys):
    if (not all(_hex(v) for v in (identity,marker_pin,succession_pin,publication_pin,checkpoint_pin))
        or type(generation) is not int or not 0<=generation<=256
        or type(observer) is not str or observer not in ("A","B")):
        raise ValueError("invalid custody manifest")
    return dict(version=1,scope=SCOPE,registry_identity=identity,
        marker_sha256=marker_pin,generation=generation,
        succession_history_sha256=succession_pin,publication_history_sha256=publication_pin,
        checkpoint_sha256=checkpoint_pin,observer=observer,
        observer_roster_sha256=roster(observer_keys),go13="HOLD")

def verify_in_transaction(*,db,identity,marker_pin,publication_config,
        observer_a,observer_b,expected_a_sha256,expected_b_sha256,
        keys_a,keys_b,expected_roster_a_sha256,expected_roster_b_sha256,
        reserved_names=(),reserved_public_keys=()):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"EXTERNAL_CUSTODY_RUNTIME_INVALID"
        if roster(keys_a)!=expected_roster_a_sha256 or roster(keys_b)!=expected_roster_b_sha256:
            return False,"EXTERNAL_CUSTODY_ROSTER_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(
                type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"EXTERNAL_CUSTODY_RESERVED_ROSTER_INVALID"
        for group in (keys_a,keys_b):
            if names&set(group) or keys&set(group.values()):
                return False,"EXTERNAL_CUSTODY_WITNESS_REUSE"
            names.update(group)
            keys.update(group.values())
        if type(publication_config) is not dict or set(publication_config)!={
            "checkpoint_config","receipts","expected_receipts_sha256","previous_receipts",
            "expected_previous_receipts_sha256","publication_keys","expected_publication_roster_sha256"}:
            return False,"EXTERNAL_CUSTODY_PUBLICATION_REQUIRED"
        result=verify_publication(db=db,identity=identity,marker_pin=marker_pin,
            reserved_names=names,reserved_public_keys=keys,**publication_config)
        if result!=(True,"VERIFIED_SUCCESSION_PUBLICATION_INFORMATIONAL_HOLD"):
            return result
        cp=publication_config["checkpoint_config"]
        lineage=cp["succession_config"]
        common=dict(identity=identity,marker_pin=marker_pin,generation=len(lineage["history"]),
            succession_pin=lineage["expected_history_sha256"],
            publication_pin=publication_config["expected_receipts_sha256"],
            checkpoint_pin=cp["expected_checkpoint_sha256"])
        for env,pin,group,observer,domain in (
                (observer_a,expected_a_sha256,keys_a,"A",DOMAIN_A),
                (observer_b,expected_b_sha256,keys_b,"B",DOMAIN_B)):
            expected=subject(**common,observer=observer,observer_keys=group)
            verify_envelope(env,pin,group,domain,expected)
        return True,"VERIFIED_DUAL_EXTERNAL_CUSTODY_INFORMATIONAL_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_EXTERNAL_CUSTODY"

def inspect(*,db,**config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"EXTERNAL_CUSTODY_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return verify_in_transaction(db=db,**config)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_EXTERNAL_CUSTODY"

def execution_permitted(*args,**kwargs):
    return False
