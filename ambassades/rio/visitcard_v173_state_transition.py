"""Verify signed state succession against independently trusted pins.
No freshness oracle, issuance, database mutation or execution authority.
Fixed witness roster; rotation requires a separate protocol.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex
from visitcard_v171_external_activation_state import subject as state_subject, DOMAIN as STATE_DOMAIN

DOMAIN=b"PALACO-RIO-V173-STATE-TRANSITION\x00"
SCOPE="RIO-VISITCARD-V17.3-STATE-TRANSITION"

def roster(keys):
    if (type(keys) is not dict or len(keys)!=2
        or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
               or type(k) is not bytes or len(k)!=32 for n,k in keys.items())
        or len(set(keys.values()))!=2):
        raise ValueError("invalid witness roster")
    return _digest({n:k.hex() for n,k in keys.items()})

def verify_envelope(env,pin,keys,domain,expected):
    roster(keys)
    if (type(env) is not dict or set(env)!={"payload","signatures"}
        or not _hex(pin) or _canonical(env["payload"])!=_canonical(expected)
        or type(env["signatures"]) is not dict or set(env["signatures"])!=set(keys)
        or any(type(s) is not str or len(s)!=86 for s in env["signatures"].values())
        or _digest(env)!=pin):
        raise ValueError("invalid signed envelope")
    for name,key in keys.items():
        Ed25519PublicKey.from_public_bytes(key).verify(
            _sig(env["signatures"][name]),domain+name.encode()+b"\x00"+_canonical(expected))

def checked_state(env,pin,keys):
    p=env["payload"]
    expected=state_subject(identity=p["registry_identity"],marker_pin=p["marker_sha256"],
        highwater_pin=p["highwater_sha256"],count=p["consumed_count"],state=p["state"],
        activation_pin=p["activation_sha256"],checkpoint_pin=p["checkpoint_sha256"])
    verify_envelope(env,pin,keys,STATE_DOMAIN,expected)
    return expected

def subject(previous,current,previous_pin,current_pin,state_keys,transition_keys):
    if not all(_hex(v) for v in (previous_pin,current_pin)):
        raise ValueError("invalid transition pins")
    if (previous["registry_identity"]!=current["registry_identity"]
        or previous["marker_sha256"]!=current["marker_sha256"]
        or current["state"]!="ACTIVE"
        or current["consumed_count"]!=previous["consumed_count"]+1
        or current["highwater_sha256"]==previous["highwater_sha256"]
        or (previous["state"]=="ACTIVE" and
            (previous["activation_sha256"]!=current["activation_sha256"]
             or previous["checkpoint_sha256"]==current["checkpoint_sha256"]))):
        raise ValueError("nonmonotonic state transition")
    state_roster=roster(state_keys)
    transition_roster=roster(transition_keys)
    if set(state_keys)&set(transition_keys) or set(state_keys.values())&set(transition_keys.values()):
        raise ValueError("transition witness reuse")
    return {"version":1,"scope":SCOPE,"registry_identity":current["registry_identity"],
        "previous_state_sha256":previous_pin,"current_state_sha256":current_pin,
        "previous_count":previous["consumed_count"],"current_count":current["consumed_count"],
        "state_roster_sha256":state_roster,"transition_roster_sha256":transition_roster,
        "go13":"HOLD"}

def verify_transition(*,previous,current,expected_previous_sha256,expected_current_sha256,
        state_keys,transition,expected_transition_sha256,transition_keys):
    try:
        p=checked_state(previous,expected_previous_sha256,state_keys)
        c=checked_state(current,expected_current_sha256,state_keys)
        expected=subject(p,c,expected_previous_sha256,expected_current_sha256,
                         state_keys,transition_keys)
        verify_envelope(transition,expected_transition_sha256,transition_keys,DOMAIN,expected)
        return True,"VERIFIED_MONOTONIC_STATE_TRANSITION_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError,
            RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_OR_NONMONOTONIC_STATE_TRANSITION"

def execution_permitted(*args,**kwargs):
    return False
