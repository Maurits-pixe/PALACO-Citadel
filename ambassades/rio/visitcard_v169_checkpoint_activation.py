"""Externally anchored historical admission policy, without local bootstrap fallback.

Trust roots and current activation pin must be supplied by independent custody.
This module is a verifier, not an activation issuer or a write authorization.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex
from visitcard_v165_evidence_checkpoint import verify_in_transaction

DOMAIN=b"PALACO-RIO-V169-CHECKPOINT-ACTIVATION\x00"
SCOPE="RIO-VISITCARD-V16.9-CHECKPOINT-REQUIRED"

def subject(identity,start,marker_pin,checkpoint_keys):
    if (not _hex(identity) or not _hex(marker_pin)
        or type(start) is not int or not 1<=start<=4096
        or type(checkpoint_keys) is not dict or len(checkpoint_keys)!=2
        or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
               or type(k) is not bytes or len(k)!=32 for n,k in checkpoint_keys.items())
        or len(set(checkpoint_keys.values()))!=2):
        raise ValueError("invalid activation subject")
    return {"version":1,"scope":SCOPE,"registry_identity":identity,
            "start_sequence":start,"marker_sha256":marker_pin,
            "checkpoint_roster_sha256":_digest({n:k.hex() for n,k in checkpoint_keys.items()}),
            "checkpoint_required":True,"go13":"HOLD"}

def verify_activation_in_transaction(*,db,identity,marker_pin,activation,
        expected_activation_sha256,activation_keys,checkpoint_config):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_ACTIVATION_RUNTIME"
        if (type(checkpoint_config) is not dict or set(checkpoint_config)!={
            "start","history","previous_history","pinned_previous_checkpoint_sha256",
            "checkpoint","pinned_checkpoint_sha256","witness_keys"}):
            return False,"ACTIVATED_CHECKPOINT_REQUIRED"
        keys=checkpoint_config["witness_keys"]
        expected=subject(identity,checkpoint_config["start"],marker_pin,keys)
        if (type(activation) is not dict or set(activation)!={"payload","signatures"}
            or not _hex(expected_activation_sha256)
            or _digest(activation)!=expected_activation_sha256
            or _canonical(activation["payload"])!=_canonical(expected)):
            return False,"ACTIVATION_PIN_OR_SUBJECT_MISMATCH"
        if (type(activation_keys) is not dict or len(activation_keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
                   or type(k) is not bytes or len(k)!=32 for n,k in activation_keys.items())
            or len(set(activation_keys.values()))!=2
            or set(activation_keys)&set(keys)
            or set(activation_keys.values())&set(keys.values())
            or type(activation["signatures"]) is not dict
            or set(activation["signatures"])!=set(activation_keys)):
            return False,"ACTIVATION_WITNESS_QUORUM_INVALID"
        for name,key in activation_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(activation["signatures"][name]),
                DOMAIN+name.encode()+b"\x00"+_canonical(expected))
        if db.execute("SELECT type FROM main.sqlite_schema WHERE name='rio_v163_evidence'").fetchall()!=[("table",)]:
            return False,"ACTIVATED_EVIDENCE_REGISTER_MISSING"
        if not checkpoint_config["history"]:
            return False,"ACTIVATED_EVIDENCE_HISTORY_EMPTY"
        return verify_in_transaction(db=db,identity=identity,**checkpoint_config)
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_HISTORICAL_ACTIVATION"

def execution_permitted(*args,**kwargs):
    return False
