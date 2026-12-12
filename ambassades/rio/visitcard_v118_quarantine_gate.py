"""Conflict-first replay with independent custody signatures. No execution authority."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v117_snapshot_conflicts import verify_conflict_ledger
from visitcard_v115_snapshot_replay import verify_rotated_attested_replay

DOMAIN=b"PALACO-RIO-V118-INCIDENT-CUSTODY\x00"
SCOPE="RIO-VISITCARD-V11.8-INCIDENT-CUSTODY"

def subject(ledger_pin,previous_pin,roster_pin,history_pin,count):
    return {"version":1,"scope":SCOPE,"ledger_sha256":ledger_pin,
            "previous_sha256":previous_pin,"snapshot_roster_history_sha256":roster_pin,
            "checkpoint_history_sha256":history_pin,"count":count,"go13":"HOLD"}

def verify_quarantine_replay(*, replay_parameters, ledger, previous_ledger,
        pinned_ledger_sha256,pinned_previous_sha256,custody_keys,custody_signatures):
    try:
        snapshot_succession=replay_parameters["snapshot_succession"]
        valid,reason=verify_conflict_ledger(snapshot_succession=snapshot_succession,
            ledger=ledger,previous_ledger=previous_ledger,
            pinned_ledger_sha256=pinned_ledger_sha256,
            pinned_previous_sha256=pinned_previous_sha256)
        if not valid:
            return False,reason
        if (type(custody_keys) is not dict or len(custody_keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or
                   type(k) is not bytes or len(k)!=32 for n,k in custody_keys.items())
            or len(set(custody_keys.values()))!=2
            or type(custody_signatures) is not dict
            or set(custody_signatures)!=set(custody_keys)):
            return False,"INCIDENT_CUSTODY_QUORUM_INVALID"
        for succession in (snapshot_succession,replay_parameters["succession"]):
            rosters=[succession["initial_roster"]]+[
                e["payload"]["new_roster"] for e in succession["history"]]
            for roster in rosters:
                if set(roster)&set(custody_keys) or set(roster.values())&{
                    k.hex() for k in custody_keys.values()}:
                    return False,"INCIDENT_CUSTODY_KEY_REUSE"
        payload=subject(pinned_ledger_sha256,pinned_previous_sha256,
            snapshot_succession["pinned_history_sha256"],
            replay_parameters["pinned_history_sha256"],len(ledger))
        for name,key in custody_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(custody_signatures[name]),
                DOMAIN+name.encode()+b"\x00"+_canonical(payload))
        return verify_rotated_attested_replay(**replay_parameters)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,InvalidSignature):
        return False,"INVALID_INCIDENT_CUSTODY"

def execution_permitted(*args,**kwargs):
    return False
