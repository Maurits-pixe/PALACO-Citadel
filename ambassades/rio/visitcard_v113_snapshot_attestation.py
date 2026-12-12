"""Verify independent snapshot attestations before opening local databases.

Trust roots and history pins must come from the independent verifier.
This does not establish external publication or production authority.
"""
from contextlib import ExitStack
import sqlite3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v112_snapshot import isolated_runtime, ROLES, MAX_TOTAL_BYTES
from visitcard_v102_archive_replay import verify_archive_replay
from visitcard_v101_archive_succession import MAX_EPOCHS

DOMAIN=b"PALACO-RIO-V113-SNAPSHOT-ATTESTATION\x00"
SCOPE="RIO-VISITCARD-V11.3-SNAPSHOT-ATTESTATION"

def hexpin(value):
    return type(value) is str and len(value)==64 and all(c in "0123456789abcdef" for c in value)

def subject(generation, checkpoint, history_pin, pins):
    if (type(generation) is not int or not 0<=generation<MAX_EPOCHS
        or not hexpin(checkpoint) or not hexpin(history_pin)
        or type(pins) is not dict or set(pins)!=set(ROLES)
        or any(not hexpin(p) for p in pins.values())):
        raise ValueError("invalid snapshot subject")
    return {"version":1,"scope":SCOPE,"generation":generation,
        "checkpoint_sha256":checkpoint,"history_sha256":history_pin,
        "snapshot_pins":dict(pins),"go13":"HOLD"}

def verify_attestation(*,generation,checkpoint,history_pin,pins,signatures,witness_keys):
    payload=subject(generation,checkpoint,history_pin,pins)
    if (type(witness_keys) is not dict or len(witness_keys)!=2
        or any(type(n) is not str or not 1<=len(n)<=128
               or type(k) is not bytes or len(k)!=32 for n,k in witness_keys.items())
        or len(set(witness_keys.values()))!=2
        or type(signatures) is not dict or set(signatures)!=set(witness_keys)):
        raise ValueError("invalid snapshot witness quorum")
    for name,key in witness_keys.items():
        Ed25519PublicKey.from_public_bytes(key).verify(
            _sig(signatures[name]),DOMAIN+name.encode()+b"\x00"+_canonical(payload))

def verify_attested_replay(*,succession,checkpoints,previous_checkpoints,
        pinned_previous_sha256,pinned_history_sha256,snapshots_by_generation,
        attestations_by_generation,witness_keys):
    try:
        if (type(checkpoints) is not list or not 1<=len(checkpoints)<=MAX_EPOCHS
            or _digest(checkpoints)!=pinned_history_sha256):
            return False,"SNAPSHOT_HISTORY_PIN_INVALID"
        for mapping in (snapshots_by_generation,attestations_by_generation):
            if (type(mapping) is not dict or any(type(k) is not int for k in mapping)
                or set(mapping)!=set(range(len(checkpoints)))):
                return False,"SNAPSHOT_GENERATION_COVERAGE_INVALID"
        # Separate the snapshot witnesses from every archive rotation key.
        reserved={}
        reserved.update(succession["initial_roster"])
        all_names=set(reserved)
        all_keys=set(reserved.values())
        for transition in succession["history"]:
            roster=transition["payload"]["new_roster"]
            all_names.update(roster)
            all_keys.update(roster.values())
        if set(witness_keys)&all_names or any(k.hex() in all_keys for k in witness_keys.values()):
            return False,"SNAPSHOT_WITNESS_REUSE"
        total=0
        with ExitStack() as stack:
            runtime={}
            for i,entry in enumerate(checkpoints):
                att=attestations_by_generation[i]
                if type(att) is not dict or set(att)!={"pins","signatures"}:
                    return False,"SNAPSHOT_ATTESTATION_INVALID"
                verify_attestation(generation=i,
                    checkpoint=entry["archive"]["pinned_checkpoint_sha256"],
                    history_pin=pinned_history_sha256,pins=att["pins"],
                    signatures=att["signatures"],witness_keys=witness_keys)
                snapshots=snapshots_by_generation[i]
                if type(snapshots) is not dict or any(type(b) is not bytes for b in snapshots.values()):
                    return False,"SNAPSHOT_BYTES_INVALID"
                total+=sum(map(len,snapshots.values()))
                if total>MAX_TOTAL_BYTES:
                    return False,"SNAPSHOT_REPLAY_BUDGET_EXCEEDED"
                runtime[i]=stack.enter_context(isolated_runtime(snapshots,att["pins"]))
            return verify_archive_replay(succession=succession,checkpoints=checkpoints,
                previous_checkpoints=previous_checkpoints,
                pinned_previous_sha256=pinned_previous_sha256,
                pinned_history_sha256=pinned_history_sha256,
                trusted_runtime_by_generation=runtime)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError,
            RecursionError,InvalidSignature,sqlite3.Error):
        return False,"UNTRUSTED_OR_INVALID_SNAPSHOT_ATTESTATION"

def execution_permitted(*args,**kwargs):
    return False
