"""Atomic publication admission with mandatory conflict and receipt reconciliation.
Legacy entrypoints remain outside this gate. External current pins are required.
"""
import sqlite3
from visitcard_v136_publication_admission import verify_admission_in_transaction
from visitcard_v130_publication_outbox import enqueue_in_transaction
from visitcard_v74_trusted_time import _digest
from visitcard_v119_incident_registry import _read,_verify
from visitcard_v118_quarantine_gate import verify_quarantine_replay
from visitcard_v122_generation_receipt import subject,verify_generation_receipt

def verify_admitted_publication(*,db,replay_parameters,previous_ledger,
        pinned_previous_sha256,pinned_ledger_sha256,custody_keys,custody_signatures,
        registry_identity,generation,challenge,receipt,expected_subject_sha256,
        receipt_keys,highwater,publication_admission):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"INVALID_CONSUMPTION_RUNTIME"
        db.execute("BEGIN IMMEDIATE")
        try:
            if db.execute("SELECT 1 FROM main.sqlite_schema WHERE lower(name)='rio_v136_admission_required' LIMIT 1").fetchone():
                return False,"LEGACY_CONSUMPTION_ROUTE_DISABLED"
            if db.execute("SELECT singleton,identity FROM rio_v124_identity").fetchall()!=[(1,registry_identity)]:
                return False,"REGISTRY_IDENTITY_MISMATCH"
            from visitcard_v126_consumption_highwater import _verify_in_transaction, MAX_RECORDS, validate_history
            if type(highwater) is not dict or set(highwater)!={"history","previous_history",
                "pinned_previous_sha256","pinned_checkpoint_sha256","checkpoint","witness_keys"}:
                return False,"HIGHWATER_CONFIGURATION_INVALID"
            result=_verify_in_transaction(db=db,identity=registry_identity,**highwater)
            if result!=(True,"VERIFIED_CONSUMPTION_HIGHWATER_INFORMATIONAL_HOLD"):
                return False,result[1]
            result=verify_admission_in_transaction(db=db,identity=registry_identity,
                highwater=highwater,admission=publication_admission)
            if result!=(True,"PUBLICATION_ADMISSION_VERIFIED_HOLD"):
                return result
            history=highwater["history"]
            if len(history)>=MAX_RECORDS:
                return False,"HIGHWATER_CAPACITY_EXHAUSTED"
            ledger=_read(db)
            verdict=_verify(ledger,previous_ledger,pinned_previous_sha256,
                pinned_ledger_sha256,replay_parameters["snapshot_succession"])
            if verdict!=(True,"VERIFIED_EMPTY_SNAPSHOT_CONFLICT_LEDGER_HOLD"):
                return False,"CONSUMPTION_"+verdict[1]
            expected=subject(registry_identity=registry_identity,
                ledger_sha256=pinned_ledger_sha256,
                checkpoint_history_sha256=replay_parameters["pinned_history_sha256"],
                roster_history_sha256=replay_parameters["snapshot_succession"]["pinned_history_sha256"],
                generation=generation,challenge=challenge)
            if db.execute("SELECT 1 FROM rio_v124_consumed WHERE challenge=?",(challenge,)).fetchone():
                return False,"CHALLENGE_ALREADY_CONSUMED"
            result=verify_generation_receipt(receipt=receipt,expected_subject=expected,
                expected_subject_sha256=expected_subject_sha256,witness_keys=receipt_keys)
            if not result[0]:
                return result
            reserved_names=set(custody_keys)
            reserved_keys={k.hex() for k in custody_keys.values()}
            for lineage in (replay_parameters["succession"],replay_parameters["snapshot_succession"]):
                for roster in [lineage["initial_roster"]]+[e["payload"]["new_roster"] for e in lineage["history"]]:
                    reserved_names.update(roster)
                    reserved_keys.update(roster.values())
            if set(receipt_keys)&reserved_names or {k.hex() for k in receipt_keys.values()}&reserved_keys:
                return False,"RECEIPT_WITNESS_REUSE"
            hwkeys=highwater["witness_keys"]
            reserved_names.update(receipt_keys)
            reserved_keys.update(k.hex() for k in receipt_keys.values())
            if set(hwkeys)&reserved_names or {k.hex() for k in hwkeys.values()}&reserved_keys:
                return False,"HIGHWATER_WITNESS_REUSE"
            result=verify_quarantine_replay(replay_parameters=replay_parameters,
                ledger=ledger,previous_ledger=previous_ledger,
                pinned_previous_sha256=pinned_previous_sha256,pinned_ledger_sha256=pinned_ledger_sha256,
                custody_keys=custody_keys,custody_signatures=custody_signatures)
            if not result[0]:
                return result
            if not db.in_transaction or _read(db)!=ledger:
                return False,"CONSUMPTION_FENCE_LOST"
            result=_verify_in_transaction(db=db,identity=registry_identity,**highwater)
            if result!=(True,"VERIFIED_CONSUMPTION_HIGHWATER_INFORMATIONAL_HOLD"):
                return False,"HIGHWATER_FENCE_DIVERGENCE"
            result=verify_admission_in_transaction(db=db,identity=registry_identity,
                highwater=highwater,admission=publication_admission)
            if result!=(True,"PUBLICATION_ADMISSION_VERIFIED_HOLD"):
                return result
            next_history=history+[{"sequence":len(history)+1,"challenge":challenge,
                                  "receipt_sha256":_digest(receipt)}]
            expected_rows=validate_history(next_history)
            db.execute("INSERT INTO rio_v124_consumed VALUES (?,?)",(challenge,_digest(receipt)))
            rows=db.execute("SELECT challenge,receipt_sha256 FROM rio_v124_consumed LIMIT ?",(MAX_RECORDS+1,)).fetchall()
            if len(rows)!=len(next_history) or set(rows)!=expected_rows:
                return False,"HIGHWATER_CONSUMPTION_READBACK_MISMATCH"
            enqueue_in_transaction(db, identity=registry_identity,
                prior_checkpoint_sha256=highwater["pinned_checkpoint_sha256"],
                previous_history=history, next_history=next_history)
            db.commit()
            return True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"
        finally:
            if db.in_transaction:
                db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError,RecursionError):
        return False,"INVALID_RECEIPT_CONSUMPTION"

def execution_permitted(*args,**kwargs):
    return False
