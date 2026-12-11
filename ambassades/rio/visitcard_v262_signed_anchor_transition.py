"""Signed historical anchor transition verification, without mutation or authority.

The roster pin, transition pin and predecessor anchor must be independently
trusted. A fixed roster is used; revocation, rotation and freshness are
separate requirements. Cryptographic separation is not organizational proof.
"""
from cryptography.exceptions import InvalidSignature
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v260_anchor_registry import _valid
from visitcard_v258_snapshot_continuity import inspect as verify_continuity
from visitcard_v256_snapshot_admission import _pin

DOMAIN=b"PALACO-RIO-V262-ANCHOR-TRANSITION\x00"
SCOPE="RIO-VISITCARD-V26.2-ANCHOR-TRANSITION"

def subject(*,identity,previous_count,previous_sha256,current_count,current_sha256,witness_keys):
    if (not _pin(identity) or not _valid(previous_count,previous_sha256)
        or not _valid(current_count,current_sha256)
        or current_count<=previous_count or current_sha256==previous_sha256):
        raise ValueError("invalid anchor transition")
    return dict(version=1,scope=SCOPE,registry_identity=identity,
        previous_count=previous_count,previous_sha256=previous_sha256,
        current_count=current_count,current_sha256=current_sha256,
        witness_roster_sha256=roster(witness_keys),go13="HOLD")

def inspect(*,identity,snapshot,previous_count,previous_sha256,current_count,current_sha256,
        transition,expected_transition_sha256,witness_keys,expected_roster_sha256,
        reserved_names,reserved_public_keys):
    try:
        if not _pin(expected_transition_sha256) or not _pin(expected_roster_sha256):
            return False,"INVALID_ANCHOR_TRANSITION"
        expected=subject(identity=identity,previous_count=previous_count,
            previous_sha256=previous_sha256,current_count=current_count,
            current_sha256=current_sha256,witness_keys=witness_keys)
        if expected["witness_roster_sha256"]!=expected_roster_sha256:
            return False,"ANCHOR_TRANSITION_ROSTER_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(
                type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"ANCHOR_TRANSITION_RESERVED_ROSTER_INVALID"
        if set(witness_keys)&names or set(witness_keys.values())&keys:
            return False,"ANCHOR_TRANSITION_WITNESS_REUSE"
        verify_envelope(transition,expected_transition_sha256,witness_keys,DOMAIN,expected)
        result=verify_continuity(snapshot=snapshot,expected_sha256=current_sha256,
            expected_count=current_count,minimum_count=previous_count,
            trusted_prefix_sha256=previous_sha256)
        if result!=(True,"VERIFIED_HISTORICAL_SNAPSHOT_CONTINUITY_HOLD"):
            return result
        return True,"VERIFIED_SIGNED_ANCHOR_TRANSITION_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError,
            RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_ANCHOR_TRANSITION"

def execution_permitted(*args,**kwargs):
    return False
