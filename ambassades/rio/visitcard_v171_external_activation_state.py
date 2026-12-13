"""Externally pinned activation state contract. No state issuance or execution authority.

The caller must obtain the latest state pin and trusted keys independently of
the database. A stale but authentic bootstrap state is not a freshness proof.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex
from visitcard_v169_checkpoint_activation import verify_activation_in_transaction

DOMAIN=b"PALACO-RIO-V171-EXTERNAL-ACTIVATION-STATE\x00"
SCOPE="RIO-VISITCARD-V17.1-EXTERNAL-ACTIVATION-STATE"

def subject(*,identity,marker_pin,highwater_pin,count,state,activation_pin=None,checkpoint_pin=None):
    if (not all(_hex(v) for v in (identity,marker_pin,highwater_pin))
        or type(count) is not int or not 0<=count<4096
        or type(state) is not str or state not in ("BOOTSTRAP","ACTIVE")):
        raise ValueError("invalid state subject")
    if state=="BOOTSTRAP":
        if activation_pin is not None or checkpoint_pin is not None:
            raise ValueError("bootstrap cannot carry active pins")
    elif not _hex(activation_pin) or not _hex(checkpoint_pin):
        raise ValueError("active pins required")
    return {"version":1,"scope":SCOPE,"registry_identity":identity,
        "marker_sha256":marker_pin,"highwater_sha256":highwater_pin,
        "consumed_count":count,"state":state,"activation_sha256":activation_pin,
        "checkpoint_sha256":checkpoint_pin,"go13":"HOLD"}

def verify_in_transaction(*,db,identity,marker_pin,highwater_pin,count,
        external_state,expected_state_sha256,state_keys,
        activation_config=None,checkpoint_config=None):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_EXTERNAL_STATE_RUNTIME"
        if (type(external_state) is not dict or set(external_state)!={"payload","signatures"}
            or not _hex(expected_state_sha256)
            or _digest(external_state)!=expected_state_sha256):
            return False,"EXTERNAL_ACTIVATION_STATE_REQUIRED_OR_DIVERGENT"
        payload=external_state["payload"]
        state=payload["state"]
        if state=="BOOTSTRAP":
            if activation_config is not None or checkpoint_config is not None:
                return False,"BOOTSTRAP_ACTIVE_CONFIGURATION_CONFLICT"
            activation_pin=checkpoint_pin=None
        else:
            if (type(activation_config) is not dict or set(activation_config)!={"activation","expected_activation_sha256","activation_keys"}
                or type(checkpoint_config) is not dict):
                return False,"ACTIVE_CONFIGURATION_REQUIRED"
            activation_pin=activation_config["expected_activation_sha256"]
            checkpoint_pin=checkpoint_config["pinned_checkpoint_sha256"]
        expected=subject(identity=identity,marker_pin=marker_pin,
            highwater_pin=highwater_pin,count=count,state=state,
            activation_pin=activation_pin,checkpoint_pin=checkpoint_pin)
        if _canonical(payload)!=_canonical(expected):
            return False,"EXTERNAL_STATE_SUBJECT_MISMATCH"
        if (type(state_keys) is not dict or len(state_keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
                   or type(k) is not bytes or len(k)!=32 for n,k in state_keys.items())
            or len(set(state_keys.values()))!=2
            or type(external_state["signatures"]) is not dict
            or set(external_state["signatures"])!=set(state_keys)):
            return False,"EXTERNAL_STATE_QUORUM_INVALID"
        for name,key in state_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(external_state["signatures"][name]),
                DOMAIN+name.encode()+b"\x00"+_canonical(expected))
        if db.execute("SELECT singleton,identity FROM main.rio_v124_identity LIMIT 2").fetchall()!=[(1,identity)]:
            return False,"EXTERNAL_STATE_IDENTITY_MISMATCH"
        if db.execute("SELECT count(*) FROM main.rio_v124_consumed").fetchone()!=(count,):
            return False,"EXTERNAL_STATE_CONSUMPTION_MISMATCH"
        if db.execute("SELECT count(*),coalesce(max(sequence),0) FROM main.rio_v130_publications").fetchone()!=(count,count):
            return False,"EXTERNAL_STATE_PUBLICATION_MISMATCH"
        if state=="BOOTSTRAP":
            if db.execute("SELECT 1 FROM main.sqlite_schema WHERE lower(name) IN ('rio_v163_evidence','rio_v163_no_update','rio_v163_no_delete') LIMIT 1").fetchone():
                return False,"BOOTSTRAP_AFTER_JOURNAL_INITIALIZATION"
            return True,"VERIFIED_EXPLICIT_BOOTSTRAP_HOLD"
        for roster in (activation_config["activation_keys"],checkpoint_config["witness_keys"]):
            if set(state_keys)&set(roster) or set(state_keys.values())&set(roster.values()):
                return False,"EXTERNAL_STATE_WITNESS_REUSE"
        result=verify_activation_in_transaction(db=db,identity=identity,
            marker_pin=marker_pin,checkpoint_config=checkpoint_config,**activation_config)
        if result!=(True,"VERIFIED_EVIDENCE_CHECKPOINT_INFORMATIONAL_HOLD"):
            return result
        return True,"VERIFIED_EXTERNAL_ACTIVE_STATE_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_EXTERNAL_ACTIVATION_STATE"

def execution_permitted(*args,**kwargs):
    return False
