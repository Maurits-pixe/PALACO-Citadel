"""Historical snapshot witness replay with independent roster succession pins."""
from contextlib import ExitStack
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v74_trusted_time import _digest
from visitcard_v112_snapshot import isolated_runtime, MAX_TOTAL_BYTES
from visitcard_v102_archive_replay import verify_archive_replay
from visitcard_v101_archive_succession import MAX_EPOCHS
from visitcard_v114_snapshot_succession import verify_snapshot_succession
from visitcard_v113_snapshot_attestation import verify_attestation

def verify_rotated_attested_replay(*,succession,checkpoints,previous_checkpoints,
        pinned_previous_sha256,pinned_history_sha256,snapshots_by_generation,
        attestations_by_generation,snapshot_succession):
    try:
        if (type(checkpoints) is not list or not 1<=len(checkpoints)<=MAX_EPOCHS
            or _digest(checkpoints)!=pinned_history_sha256):
            return False,"SNAPSHOT_HISTORY_PIN_INVALID"
        for mapping in (snapshots_by_generation,attestations_by_generation):
            if (type(mapping) is not dict or any(type(k) is not int for k in mapping)
                or set(mapping)!=set(range(len(checkpoints)))):
                return False,"SNAPSHOT_GENERATION_COVERAGE_INVALID"
        ok, reason=verify_snapshot_succession(**snapshot_succession)
        if not ok:
            return False,"V114_"+reason
        history=snapshot_succession["history"]
        if len(history)+1!=len(checkpoints):
            return False,"SNAPSHOT_ROSTER_GENERATION_MISMATCH"
        rosters=[snapshot_succession["initial_roster"]]+[
            event["payload"]["new_roster"] for event in history]
        # Separate the snapshot witnesses from every archive rotation key.
        reserved={}
        reserved.update(succession["initial_roster"])
        all_names=set(reserved)
        all_keys=set(reserved.values())
        for transition in succession["history"]:
            roster=transition["payload"]["new_roster"]
            all_names.update(roster)
            all_keys.update(roster.values())
        if any(set(roster)&all_names or set(roster.values())&all_keys for roster in rosters):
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
                    signatures=att["signatures"],witness_keys={n:bytes.fromhex(k) for n,k in rosters[i].items()})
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
