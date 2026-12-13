"""Hold a SQLite writer reservation throughout informational recovery replay.

The reservation fences cooperating writers on the same database, not
external file replacement or state changes after the transaction ends.
Caller must provide independent pins and a dedicated trusted connection.
"""
import sqlite3
from visitcard_v74_trusted_time import _digest
from visitcard_v119_incident_registry import _read, _verify
from visitcard_v118_quarantine_gate import verify_quarantine_replay

def verify_atomic_recovery(*, incident_db, replay_parameters, previous_ledger,
        pinned_previous_sha256, pinned_ledger_sha256,
        custody_keys, custody_signatures):
    try:
        if type(incident_db) is not sqlite3.Connection or incident_db.in_transaction:
            return False,"INVALID_ATOMIC_RECOVERY_RUNTIME"
        incident_db.execute("BEGIN IMMEDIATE")
        try:
            ledger=_read(incident_db)
            verdict=_verify(ledger,previous_ledger,pinned_previous_sha256,
                pinned_ledger_sha256,replay_parameters["snapshot_succession"])
            if verdict!=(True,"VERIFIED_EMPTY_SNAPSHOT_CONFLICT_LEDGER_HOLD"):
                return False,"ATOMIC_RECOVERY_"+verdict[1]
            if (ledger!=[] or previous_ledger!=[] or
                pinned_previous_sha256!=_digest([]) or
                pinned_ledger_sha256!=_digest([])):
                return False,"ATOMIC_RECOVERY_EMPTY_HISTORY_REQUIRED"
            result=verify_quarantine_replay(replay_parameters=replay_parameters,
                ledger=[],previous_ledger=[],
                pinned_previous_sha256=pinned_previous_sha256,
                pinned_ledger_sha256=pinned_ledger_sha256,
                custody_keys=custody_keys,custody_signatures=custody_signatures)
            if not result[0]:
                return result
            if not incident_db.in_transaction or _read(incident_db)!=ledger:
                return False,"ATOMIC_RECOVERY_FENCE_LOST"
            return result
        finally:
            if incident_db.in_transaction:
                incident_db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            IndexError,OverflowError,RecursionError):
        return False,"ATOMIC_RECOVERY_FAILED"

def execution_permitted(*args,**kwargs):
    return False
