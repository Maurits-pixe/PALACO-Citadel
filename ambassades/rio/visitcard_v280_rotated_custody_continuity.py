"""RIO v28.0 independent dual-custody historical continuity and equivocation.

This read-only verifier requires a complete independently pinned history of
paired, authenticated v27.8 custody envelopes for successive publication
checkpoints. Historical witness signatures are explicitly reverified.
The v27.8 current-source verification remains mandatory.

Externally trusted pins, history and witness keys are supplied by the
caller; this module neither publishes, persists nor authorizes anything.
GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import sqlite3

from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v278_rotated_publication_custody import (
    DOMAIN_A, DOMAIN_B, SCOPE as SOURCE_SCOPE,
    verify_in_transaction as verify_source,
)
from visitcard_v266_anchor_ledger import MAX_RECORDS, ERRORS
from visitcard_v256_snapshot_admission import _pin
from visitcard_v74_trusted_time import _digest

SCOPE="RIO-VISITCARD-V28.0-ROTATED-CUSTODY-CONTINUITY"
ZERO="0"*64


def _validate_pair(*,pair,identity,sequence,keys_a,keys_b,
                   expected_roster_a_sha256,expected_roster_b_sha256):
    if (type(pair) is not dict or set(pair)!={"a","b"}):
        raise ValueError("invalid custody pair")
    a,b=pair["a"],pair["b"]
    if (type(a) is not dict or type(b) is not dict
        or type(a.get("payload")) is not dict
        or type(b.get("payload")) is not dict):
        raise ValueError("invalid custody envelope")
    pa,pb=a["payload"],b["payload"]
    fields={
        "version","scope","registry_identity","observer","count",
        "publication_history_sha256","publication_end_sha256",
        "checkpoint_history_sha256","checkpoint_end_sha256",
        "publication_roster_sha256","observer_roster_sha256",
        "anchor_sha256","history_sha256","end_sha256",
        "succession_history_sha256","transition_roster_sha256",
        "checkpoint_roster_sha256","go13",
    }
    if (set(pa)!=fields or set(pb)!=fields
        or type(pa["count"]) is not int or pa["count"]!=sequence
        or type(pb["count"]) is not int or pb["count"]!=sequence
        or pa["registry_identity"]!=identity or pb["registry_identity"]!=identity
        or pa["scope"]!=SOURCE_SCOPE or pb["scope"]!=SOURCE_SCOPE
        or pa["version"]!=1 or pb["version"]!=1
        or pa["go13"]!="HOLD" or pb["go13"]!="HOLD"
        or pa["observer"]!="A" or pb["observer"]!="B"
        or pa["observer_roster_sha256"]!=expected_roster_a_sha256
        or pb["observer_roster_sha256"]!=expected_roster_b_sha256):
        raise ValueError("invalid custody subject")
    linked={key:pa[key] for key in fields if key not in (
        "observer","observer_roster_sha256")}
    if any(pb[key]!=value for key,value in linked.items()):
        raise ValueError("custody observer split view")
    for field in (
        "publication_history_sha256","publication_end_sha256",
        "checkpoint_history_sha256","checkpoint_end_sha256",
        "publication_roster_sha256","anchor_sha256","history_sha256",
        "end_sha256","succession_history_sha256","transition_roster_sha256",
        "checkpoint_roster_sha256"):
        if not _pin(pa[field]):
            raise ValueError("invalid custody digest")
    verify_envelope(a,_digest(a),keys_a,DOMAIN_A,pa)
    verify_envelope(b,_digest(b),keys_b,DOMAIN_B,pb)
    return linked


def verify_in_transaction(*,db,identity,source_config,history,previous_history,
        expected_history_sha256,expected_previous_sha256,
        minimum_sequence,trusted_pair_sha256,
        keys_a,keys_b,expected_roster_a_sha256,expected_roster_b_sha256,
        reserved_names=(),reserved_public_keys=()):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"CUSTODY_CONTINUITY_RUNTIME_INVALID"
        if (not _pin(identity) or type(source_config) is not dict
            or type(history) is not list or type(previous_history) is not list
            or not 1<=len(history)<=MAX_RECORDS
            or type(minimum_sequence) is not int
            or not 1<=minimum_sequence<=len(history)
            or not all(_pin(v) for v in (
                expected_history_sha256,expected_previous_sha256,
                trusted_pair_sha256,expected_roster_a_sha256,
                expected_roster_b_sha256))):
            return False,"INVALID_CUSTODY_CONTINUITY_CONFIGURATION"
        if (len(previous_history)>len(history)
            or history[:len(previous_history)]!=previous_history
            or _digest(previous_history)!=expected_previous_sha256
            or _digest(history)!=expected_history_sha256):
            return False,"CUSTODY_CONTINUITY_FORK_OR_ROLLBACK"
        if (roster(keys_a)!=expected_roster_a_sha256
            or roster(keys_b)!=expected_roster_b_sha256):
            return False,"CUSTODY_CONTINUITY_ROSTER_INVALID"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if (any(type(name) is not str for name in names)
            or any(type(key) is not bytes or len(key)!=32 for key in keys)
            or set(keys_a)&set(keys_b)
            or set(keys_a.values())&set(keys_b.values())
            or (set(keys_a)|set(keys_b))&names
            or (set(keys_a.values())|set(keys_b.values()))&keys):
            return False,"CUSTODY_CONTINUITY_WITNESS_REUSE"
        for seq,pair in enumerate(history,1):
            _validate_pair(pair=pair,identity=identity,sequence=seq,
                keys_a=keys_a,keys_b=keys_b,
                expected_roster_a_sha256=expected_roster_a_sha256,
                expected_roster_b_sha256=expected_roster_b_sha256)
        if _digest(history[minimum_sequence-1])!=trusted_pair_sha256:
            return False,"CUSTODY_CONTINUITY_TRUSTED_PREFIX_DIVERGENCE"
        if set(source_config)!={
            "transition_keys","expected_transition_roster_sha256",
            "publication_config","observer_a","observer_b",
            "expected_a_sha256","expected_b_sha256",
            "keys_a","keys_b","expected_roster_a_sha256",
            "expected_roster_b_sha256","reserved_names",
            "reserved_public_keys"}:
            return False,"CUSTODY_CONTINUITY_SOURCE_REQUIRED"
        if (source_config["keys_a"]!=keys_a or source_config["keys_b"]!=keys_b
            or source_config["expected_roster_a_sha256"]!=expected_roster_a_sha256
            or source_config["expected_roster_b_sha256"]!=expected_roster_b_sha256):
            return False,"CUSTODY_CONTINUITY_SOURCE_ROSTER_MISMATCH"
        last=history[-1]
        if (last["a"]!=source_config["observer_a"]
            or last["b"]!=source_config["observer_b"]):
            return False,"CUSTODY_CONTINUITY_SOURCE_HEAD_MISMATCH"
        result=verify_source(db=db,identity=identity,**source_config)
        if result!=(True,"VERIFIED_DUAL_ROTATED_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD"):
            return result
        return True,"VERIFIED_ROTATED_CUSTODY_CONTINUITY_INFORMATIONAL_HOLD"
    except ERRORS:
        return False,"INVALID_ROTATED_CUSTODY_CONTINUITY"


def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"CUSTODY_CONTINUITY_RUNTIME_INVALID"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except ERRORS:
        return False,"INVALID_ROTATED_CUSTODY_CONTINUITY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
