"""Read-only publication registry checkpoint witness succession. External pins are trust inputs.
Every rotation replaces both keys and identities. No issuance or release.
"""
from cryptography.exceptions import InvalidSignature
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest

OUT_DOMAIN=b"PALACO-RIO-V235-PUBLICATION-REGISTRY-CHECKPOINT-SUCCESSION-OUT\x00"
IN_DOMAIN=b"PALACO-RIO-V235-PUBLICATION-REGISTRY-CHECKPOINT-SUCCESSION-IN\x00"
SCOPE="RIO-VISITCARD-V23.5-PUBLICATION-REGISTRY-CHECKPOINT-SUCCESSION"
MAX_ROTATIONS=256
GENESIS="0"*64

def encoded(keys):
    roster(keys)
    return {n:k.hex() for n,k in keys.items()}

def decoded(value):
    if type(value) is not dict or len(value)!=2 or not all(_hex(v) for v in value.values()):
        raise ValueError("invalid encoded roster")
    keys={n:bytes.fromhex(k) for n,k in value.items()}
    roster(keys)
    return keys

def subject(*,identity,marker_pin,generation,previous_pin,old_keys,new_keys):
    if not all(_hex(v) for v in (identity,marker_pin,previous_pin)):
        raise ValueError("invalid succession anchor")
    if type(generation) is not int or not 1<=generation<=MAX_ROTATIONS:
        raise ValueError("invalid generation")
    if (generation==1)!=(previous_pin==GENESIS):
        raise ValueError("invalid predecessor anchor")
    old=encoded(old_keys)
    new=encoded(new_keys)
    if set(old)&set(new) or set(old.values())&set(new.values()):
        raise ValueError("rotation must replace entire roster")
    return dict(version=1,scope=SCOPE,registry_identity=identity,
        marker_sha256=marker_pin,generation=generation,
        previous_sha256=previous_pin,old_roster=old,new_roster=new,
        retired_roster_sha256=roster(old_keys),go13="HOLD")

def verify_succession(*,identity,marker_pin,initial_keys,expected_initial_roster_sha256,
        history,previous_history,expected_history_sha256,expected_previous_history_sha256,
        expected_current_roster_sha256,reserved_names,reserved_public_keys):
    try:
        if not all(_hex(v) for v in (identity,marker_pin,expected_initial_roster_sha256,
                expected_history_sha256,expected_previous_history_sha256,expected_current_roster_sha256)):
            return False,"INVALID_PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION"
        if roster(initial_keys)!=expected_initial_roster_sha256:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_INITIAL_ROSTER_DIVERGENCE"
        if (type(history) is not list or type(previous_history) is not list
            or len(history)>MAX_ROTATIONS or len(previous_history)>len(history)):
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_HISTORY_INVALID"
        if history[:len(previous_history)]!=previous_history:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_PREFIX_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(
                type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_RESERVED_ROSTER_INVALID"
        if set(initial_keys)&names or set(initial_keys.values())&keys:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"
        current=initial_keys
        seen_names=set(current)
        seen_keys=set(current.values())
        previous_pin=GENESIS
        for generation,event in enumerate(history,1):
            if type(event) is not dict or set(event)!={"outgoing","incoming"}:
                return False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_EVENT_INVALID"
            incoming=event["incoming"]
            outgoing=event["outgoing"]
            new=decoded(incoming["payload"]["new_roster"])
            if set(new)&seen_names or set(new.values())&seen_keys:
                return False,"PUBLICATION_REGISTRY_CHECKPOINT_RETIRED_WITNESS_REUSE"
            if set(new)&names or set(new.values())&keys:
                return False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"
            expected=subject(identity=identity,marker_pin=marker_pin,generation=generation,
                previous_pin=previous_pin,old_keys=current,new_keys=new)
            verify_envelope(outgoing,_digest(outgoing),current,OUT_DOMAIN,expected)
            verify_envelope(incoming,_digest(incoming),new,IN_DOMAIN,expected)
            seen_names.update(new)
            seen_keys.update(new.values())
            current=new
            previous_pin=_digest(event)
        if (_digest(history)!=expected_history_sha256
            or _digest(previous_history)!=expected_previous_history_sha256):
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_HISTORY_PIN_DIVERGENCE"
        if roster(current)!=expected_current_roster_sha256:
            return False,"PUBLICATION_REGISTRY_CHECKPOINT_CURRENT_ROSTER_DIVERGENCE"
        return True,"VERIFIED_PUBLICATION_REGISTRY_CHECKPOINT_WITNESS_SUCCESSION_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError,
            RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION"

def execution_permitted(*args,**kwargs):
    return False
