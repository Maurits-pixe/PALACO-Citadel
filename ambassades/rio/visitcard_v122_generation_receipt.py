"""Verify signed informational receipts against independent current anchors.

A logical database identity is not a physical file identity. Exact clones
cannot be distinguished by this protocol. Never grants execution authority.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_witness_enrollment import _canonical
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V122-GENERATION-RECEIPT\x00"
SCOPE="RIO-VISITCARD-V12.2-GENERATION-RECEIPT"

def _hex(value):
    return type(value) is str and len(value)==64 and all(c in "0123456789abcdef" for c in value)

def subject(*,registry_identity,ledger_sha256,checkpoint_history_sha256,
            roster_history_sha256,generation,challenge):
    if (any(not _hex(v) for v in (registry_identity,ledger_sha256,
            checkpoint_history_sha256,roster_history_sha256,challenge))
        or type(generation) is not int or not 0<=generation<=4096):
        raise ValueError("invalid generation receipt subject")
    return {"version":1,"scope":SCOPE,"registry_identity":registry_identity,
        "ledger_sha256":ledger_sha256,"checkpoint_history_sha256":checkpoint_history_sha256,
        "roster_history_sha256":roster_history_sha256,"generation":generation,
        "challenge":challenge,"go13":"HOLD"}

def verify_generation_receipt(*,receipt,expected_subject,expected_subject_sha256,
                              witness_keys):
    try:
        if type(expected_subject) is not dict:
            raise ValueError("invalid expected subject")
        fields={k:v for k,v in expected_subject.items() if k not in ("version","scope","go13")}
        expected=subject(**fields)
        if expected!=expected_subject or _digest(expected)!=expected_subject_sha256:
            return False,"GENERATION_ANCHOR_INVALID"
        if (type(receipt) is not dict or set(receipt)!={"payload","signatures"}
            or _canonical(receipt["payload"])!=_canonical(expected)):
            return False,"GENERATION_SUBJECT_MISMATCH"
        if (type(witness_keys) is not dict or len(witness_keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or
                   type(k) is not bytes or len(k)!=32 for n,k in witness_keys.items())
            or len(set(witness_keys.values()))!=2
            or type(receipt["signatures"]) is not dict
            or set(receipt["signatures"])!=set(witness_keys)):
            return False,"GENERATION_QUORUM_INVALID"
        for name,key in witness_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(receipt["signatures"][name]),
                DOMAIN+name.encode()+b"\x00"+_canonical(expected))
        return True,"VERIFIED_GENERATION_RECEIPT_INFORMATIONAL_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            RecursionError,InvalidSignature):
        return False,"INVALID_GENERATION_RECEIPT"

def execution_permitted(*args,**kwargs):
    return False
