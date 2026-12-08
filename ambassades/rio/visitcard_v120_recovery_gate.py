"""Verify durable incident state before entering the signed quarantine gate.

Independent pins and custody keys are trusted caller inputs, not database
metadata. This is informational only and never authorizes execution.
"""
import sqlite3
from visitcard_v74_trusted_time import _digest
from visitcard_v119_incident_registry import inspect_registry
from visitcard_v118_quarantine_gate import verify_quarantine_replay

def verify_recovered_replay(*, incident_db, replay_parameters, previous_ledger,
        pinned_previous_sha256, pinned_ledger_sha256,
        custody_keys, custody_signatures):
    try:
        # Only the independently pinned empty ledger can admit replay.
        # Nonempty or malformed history always denies, including after recovery.
        verdict=inspect_registry(incident_db,
            snapshot_succession=replay_parameters["snapshot_succession"],
            previous_ledger=previous_ledger,
            pinned_previous_sha256=pinned_previous_sha256,
            pinned_ledger_sha256=pinned_ledger_sha256)
        if verdict!=(True,"VERIFIED_EMPTY_SNAPSHOT_CONFLICT_LEDGER_HOLD"):
            return False,"RECOVERY_"+verdict[1]
        if (pinned_ledger_sha256!=_digest([]) or
            pinned_previous_sha256!=_digest([]) or previous_ledger!=[]):
            return False,"RECOVERY_EMPTY_HISTORY_REQUIRED"
        result=verify_quarantine_replay(replay_parameters=replay_parameters,
            ledger=[],previous_ledger=[],
            pinned_ledger_sha256=pinned_ledger_sha256,
            pinned_previous_sha256=pinned_previous_sha256,
            custody_keys=custody_keys,custody_signatures=custody_signatures)
        if not result[0]:
            return result
        # Recheck durable state after replay; a newly committed incident
        # invalidates the informational result. This is not a global lock.
        final=inspect_registry(incident_db,
            snapshot_succession=replay_parameters["snapshot_succession"],
            previous_ledger=[],pinned_previous_sha256=pinned_previous_sha256,
            pinned_ledger_sha256=pinned_ledger_sha256)
        if final!=(True,"VERIFIED_EMPTY_SNAPSHOT_CONFLICT_LEDGER_HOLD"):
            return False,"RECOVERY_STATE_CHANGED_OR_INVALID"
        return result
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            IndexError,OverflowError,RecursionError):
        return False,"INVALID_RECOVERY_GATE"

def execution_permitted(*args,**kwargs):
    return False
