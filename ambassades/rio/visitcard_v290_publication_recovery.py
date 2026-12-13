"""RIO v29.0 authenticated checkpoint publication receipt reconciliation.

Local persistence only. An independently pinned receipt attests publication;
it does not establish actual remote durability or advance an external pin.
"""
import json
import sqlite3

from visitcard_v289_producer_checkpoint import (
    verify_in_transaction as verify_checkpoint, PASS as CHECKPOINT_PASS,
    RECOVERY, _count,
)
from visitcard_v288_producer_journal import _history, _hash
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V290-PUBLICATION-RECEIPT\x00"
SCOPE = "RIO-V29.0-PUBLICATION-RECEIPT"
TABLE = "rio_v290_publication_receipts"
MAX_RECEIPT_BYTES = 8192
PASS = "PRODUCER_PUBLICATION_RECEIPT_RECORDED_INFORMATIONAL_HOLD"
ALREADY = "PRODUCER_PUBLICATION_RECEIPT_ALREADY_RECORDED_HOLD"


def subject(*, producer_id, registry_identity, previous_pin, previous_count,
            current_pin, current_count, checkpoint_roster_pin, publisher_keys):
    if (not all(_pin(p) for p in (producer_id, registry_identity, previous_pin,
                                  current_pin, checkpoint_roster_pin))
            or previous_pin == current_pin
            or not _count(previous_count) or not _count(current_count)
            or previous_count >= current_count):
        raise ValueError("invalid publication transition")
    return dict(version=1, scope=SCOPE, producer_id=producer_id,
        registry_identity=registry_identity, previous_checkpoint_sha256=previous_pin,
        previous_count=previous_count, current_checkpoint_sha256=current_pin,
        current_count=current_count, checkpoint_roster_sha256=checkpoint_roster_pin,
        publisher_roster_sha256=roster(publisher_keys), go13="HOLD")


def reconcile(*, db, producer_id, registry_identity, previous_raw, previous_pin,
        previous_count, current_raw, current_pin, current_count, minimum_count,
        checkpoint_keys, checkpoint_roster_pin, publisher_keys,
        publisher_roster_pin, receipt_raw, expected_receipt_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_PUBLICATION_RUNTIME"
    try:
        if (type(checkpoint_keys) is not dict or type(publisher_keys) is not dict
                or len(checkpoint_keys) != 2 or len(publisher_keys) != 2
                or not _pin(publisher_roster_pin) or not _pin(expected_receipt_sha256)
                or type(receipt_raw) is not bytes
                or not 1 <= len(receipt_raw) <= MAX_RECEIPT_BYTES
                or not _count(minimum_count)):
            return False, "INVALID_PUBLICATION_RECEIPT"
        ck, pk = dict(checkpoint_keys), dict(publisher_keys)
        if roster(ck) != checkpoint_roster_pin or roster(pk) != publisher_roster_pin:
            return False, "PUBLICATION_ROSTER_DIVERGENCE"
        if set(ck) & set(pk) or set(ck.values()) & set(pk.values()):
            return False, "PUBLICATION_WITNESS_REUSE"
        expected = subject(producer_id=producer_id, registry_identity=registry_identity,
            previous_pin=previous_pin, previous_count=previous_count,
            current_pin=current_pin, current_count=current_count,
            checkpoint_roster_pin=checkpoint_roster_pin, publisher_keys=pk)
        if current_count < minimum_count:
            return False, "PUBLICATION_ROLLBACK"
        if _hash(receipt_raw) != expected_receipt_sha256:
            return False, "PUBLICATION_RECEIPT_PIN_DIVERGENCE"
        receipt = json.loads(receipt_raw.decode("utf-8"))
        if _canonical(receipt) != receipt_raw:
            return False, "INVALID_PUBLICATION_RECEIPT"
        verify_envelope(receipt, expected_receipt_sha256, pk, DOMAIN, expected)
        db.execute("BEGIN IMMEDIATE")
        state = _history(db, producer_id, registry_identity)
        producer_pins = state["revoked"] | {state["policy"]["key_sha256"]}
        if any(_hash(key) in producer_pins for key in pk.values()):
            return False, "PUBLICATION_WITNESS_REUSE"
        common = dict(db=db, producer_id=producer_id, registry_identity=registry_identity,
                      witness_keys=ck, expected_roster_sha256=checkpoint_roster_pin)
        old = verify_checkpoint(**common, checkpoint_raw=previous_raw,
            expected_checkpoint_sha256=previous_pin, expected_count=previous_count,
            minimum_count=previous_count)
        if old != (False, RECOVERY):
            return False, "PUBLICATION_PREDECESSOR_DIVERGENCE"
        new = verify_checkpoint(**common, checkpoint_raw=current_raw,
            expected_checkpoint_sha256=current_pin, expected_count=current_count,
            minimum_count=minimum_count)
        if new != (True, CHECKPOINT_PASS):
            return False, "PUBLICATION_SUCCESSOR_DIVERGENCE"
        db.execute("CREATE TABLE IF NOT EXISTS main." + TABLE +
            " (previous_pin TEXT PRIMARY KEY NOT NULL, current_pin TEXT NOT NULL UNIQUE,"
            " receipt_pin TEXT NOT NULL UNIQUE, receipt BLOB NOT NULL"
            " CHECK(length(receipt) BETWEEN 1 AND 8192))")
        for action in ("UPDATE", "DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v290_no_" + action.lower()
                + " BEFORE " + action + " ON " + TABLE
                + " BEGIN SELECT RAISE(ABORT,'append only'); END")
        row = (previous_pin, current_pin, expected_receipt_sha256, receipt_raw)
        sql = ("SELECT previous_pin,current_pin,receipt_pin,"
               " CASE WHEN length(receipt)<=8192 THEN receipt ELSE NULL END FROM main."
               + TABLE + " WHERE previous_pin=? OR current_pin=? OR receipt_pin=? LIMIT 2")
        args = row[:3]
        found = db.execute(sql, args).fetchall()
        if found:
            if found != [row]:
                return False, "PUBLICATION_RECEIPT_CONFLICT"
            db.commit()
            return True, ALREADY
        db.execute("INSERT INTO main." + TABLE + " VALUES(?,?,?,?)", row)
        if db.execute(sql, args).fetchall() != [row]:
            return False, "PUBLICATION_READBACK_DIVERGENCE"
        db.commit()
        return True, PASS
    except ERRORS:
        return False, "INVALID_PUBLICATION_RECEIPT"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
