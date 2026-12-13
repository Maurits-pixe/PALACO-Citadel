"""RIO v30.7 historical rotation ledger verification; read-only HOLD.

Replay original signed lifecycle prefixes in a private database. The
current ledger remains independently verified; no keys are persisted.
"""
import sqlite3

from cryptography.exceptions import InvalidTag
from visitcard_v306_key_rotation import TABLE, _row, _verified, _frame, REPLAY_FIELDS
from visitcard_v305_encrypted_archive_ledger import (
    replay, verify_in_transaction as verify_ledger, PASS as LEDGER_PASS,
)
from visitcard_v304_encrypted_custody import TABLE as ORIGINAL, _stored, key_pin
from visitcard_v303_historical_archive import RECEIPTS, live_receipt, MAX_ARCHIVES, MAX_ARCHIVE_BYTES
from visitcard_v288_producer_journal import _hash
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN=b"PALACO-RIO-V307-ROTATION-LEDGER-CHECKPOINT\x00"
SET_DOMAIN=b"PALACO-RIO-V307-ROTATION-SET\x00"
PASS="VERIFIED_HISTORICAL_ROTATION_LEDGER_INFORMATIONAL_HOLD"


def set_pin(entries):
    if (type(entries) is not tuple or len(entries)>MAX_ARCHIVES
            or any(type(e) is not tuple or len(e)!=4 or not all(_pin(p) for p in e)
                   for e in entries)
            or tuple(sorted(entries))!=entries or len({e[0] for e in entries})!=len(entries)
            or len({e[1] for e in entries})!=len(entries)):
        raise ValueError("invalid rotation set")
    return _hash(SET_DOMAIN+_canonical(entries))


def subject(*, federation_id, entries, previous_entries, ledger_head,
            ledger_checkpoint_pin, recovery_roster_pin, witness_keys):
    if not all(_pin(p) for p in (federation_id,ledger_head,ledger_checkpoint_pin,recovery_roster_pin)):
        raise ValueError("invalid checkpoint scope")
    current,previous=set_pin(entries),set_pin(previous_entries)
    if not set(previous_entries)<=set(entries):
        raise ValueError("rotation rollback")
    return dict(version=1,scope="RIO-V30.7-ROTATION-LEDGER-CHECKPOINT",
        federation_id=federation_id,count=len(entries),set_sha256=current,
        previous_count=len(previous_entries),previous_set_sha256=previous,
        ledger_head_sha256=ledger_head,ledger_checkpoint_sha256=ledger_checkpoint_pin,
        recovery_roster_sha256=recovery_roster_pin,witness_roster_sha256=roster(witness_keys),
        go13="HOLD",authorization="DENY")


def _historical_ledger(current, checkpoint_raw, checkpoint_pin):
    if _hash(checkpoint_raw)!=checkpoint_pin:
        raise ValueError("historical checkpoint pin")
    p=_envelope(checkpoint_raw,8192)["payload"]
    count=p["count"]
    if type(count) is not int or not 1<=count<=current["expected_count"]:
        raise ValueError("historical count")
    old=dict(current,events=current["events"][:count],expected_count=count,
        expected_head=p["head_sha256"],minimum_count=p["minimum_count"],
        trusted_prefix_head=p["trusted_prefix_sha256"],checkpoint_raw=checkpoint_raw,
        expected_checkpoint_sha256=checkpoint_pin,expected_set_sha256=p["archive_set_sha256"])
    bindings,_=replay(**{k:old[k] for k in REPLAY_FIELDS})
    old["decryption_keys"]={b["key_sha256"]:current["decryption_keys"][b["key_sha256"]]
                            for b in bindings.values()}
    return old,bindings


def _private_db(db, bindings):
    private=sqlite3.connect(":memory:",isolation_level=None)
    try:
        private.execute("BEGIN")
        private.execute("CREATE TABLE main."+ORIGINAL+
                        " (incident_pin TEXT PRIMARY KEY,package_pin TEXT,package BLOB)")
        private.execute("CREATE TABLE main."+RECEIPTS+
                        " (incident_pin TEXT PRIMARY KEY,attestation BLOB)")
        for pin,b in bindings.items():
            package=_stored(db,pin)
            attestation=live_receipt(db,pin)
            if package is None or package[0]!=b["package_sha256"] or type(attestation) is not bytes:
                raise ValueError("missing historical source")
            private.execute("INSERT INTO main."+ORIGINAL+" VALUES(?,?,?)",(pin,*package))
            private.execute("INSERT INTO main."+RECEIPTS+" VALUES(?,?)",(pin,attestation))
        return private
    except BaseException:
        private.close()
        raise


def verify_in_transaction(*, db, ledger, entries, previous_entries,
        expected_set_sha256, expected_previous_set_sha256, historical_checkpoints,
        rotation_keys, recovery_keys, recovery_roster_pin, witness_keys,
        witness_roster_pin, checkpoint_raw, expected_checkpoint_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_ROTATION_LEDGER_RUNTIME"
        if (type(ledger) is not dict or "db" in ledger
                or any(type(k) is not dict for k in (historical_checkpoints,rotation_keys,
                                                    recovery_keys,witness_keys))
                or len(historical_checkpoints)>MAX_ARCHIVES or len(rotation_keys)>MAX_ARCHIVES):
            raise ValueError("invalid rotation ledger configuration")
        ledger=dict(ledger)
        checkpoints,dk,rk,wk=map(dict,(historical_checkpoints,rotation_keys,recovery_keys,witness_keys))
        if (roster(rk)!=recovery_roster_pin or roster(wk)!=witness_roster_pin
                or set_pin(entries)!=expected_set_sha256
                or set_pin(previous_entries)!=expected_previous_set_sha256):
            raise ValueError("rotation anchors")
        names,public=set(),set()
        for keys in (rk,wk,ledger["custody_keys"],ledger["archive_keys"]):
            roster(keys)
            if names&set(keys) or public&set(keys.values()):
                raise ValueError("rotation ledger role reuse")
            names.update(keys)
            public.update(keys.values())
        expected=subject(federation_id=ledger["federation_id"],entries=entries,
            previous_entries=previous_entries,ledger_head=ledger["expected_head"],
            ledger_checkpoint_pin=ledger["expected_checkpoint_sha256"],
            recovery_roster_pin=recovery_roster_pin,witness_keys=wk)
        verify_envelope(_envelope(checkpoint_raw,8192),expected_checkpoint_sha256,wk,DOMAIN,expected)
        result=verify_ledger(db=db,**ledger)
        if type(result) is not tuple or result!=(True,LEDGER_PASS) or result[0] is not True:
            raise ValueError("current ledger refused")
        bindings,_=replay(**{k:ledger[k] for k in REPLAY_FIELDS})
        objects=db.execute("SELECT type FROM main.sqlite_master WHERE name=?",(TABLE,)).fetchall()
        if objects not in ([],[("table",)]):
            raise ValueError("invalid rotation table")
        count=db.execute("SELECT count(*) FROM main."+TABLE).fetchone()[0] if objects else 0
        if count!=len(entries):
            return False,"ROTATION_LEDGER_COUNT_DIVERGENCE"
        if set(checkpoints)!={e[3] for e in entries}:
            raise ValueError("historical checkpoint set")
        nonces={(b["key_sha256"],_frame(_stored(db,pin)[1])[1]) for pin,b in bindings.items()}
        required=set()
        total=0
        for incident,package_pin,proof_pin,historical_pin in entries:
            row=_row(db,incident)
            if row is None or row[2:4]!=(package_pin,proof_pin):
                raise ValueError("rotation row divergence")
            key,nonce,_,_,raw,proof=row
            if type(raw) is not bytes or type(proof) is not bytes:
                raise ValueError("rotation bytes")
            total+=len(raw)+len(proof)
            if total>MAX_ARCHIVE_BYTES:
                raise ValueError("rotation ledger byte budget")
            if (key,nonce) in nonces:
                return False,"ROTATION_LEDGER_NONCE_REUSE"
            nonces.add((key,nonce))
            required.add(key)
            if key_pin(dk[key])!=key:
                raise ValueError("rotation key divergence")
            old,subset=_historical_ledger(ledger,checkpoints[historical_pin],historical_pin)
            # Verify each exact original prefix, including its original
            # checkpoint, active key and archive set, with v30.6.
            private=_private_db(db,subset)
            try:
                verified=_verified(private,ledger=old,incident_pin=incident,
                    new_package_raw=raw,new_package_pin=package_pin,new_key=dk[key],
                    recovery_keys=rk,recovery_roster_pin=recovery_roster_pin,
                    proof_raw=proof,proof_pin=proof_pin)
                if verified!=row:
                    raise ValueError("historical rotation divergence")
            finally:
                private.close()
        if set(dk)!=required:
            raise ValueError("rotation key set")
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_HISTORICAL_ROTATION_LEDGER"


def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_ROTATION_LEDGER_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_HISTORICAL_ROTATION_LEDGER"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
