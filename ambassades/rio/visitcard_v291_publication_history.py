"""RIO v29.1 complete pinned publication history inspection; HOLD only.

Fixed witness rosters; independently provisioned genesis and history pins.
No external publication, write authorization or automatic anchor advancement.
"""
import json
import sqlite3

from visitcard_v290_publication_recovery import (
    TABLE, DOMAIN, subject as publication_subject, MAX_RECEIPT_BYTES,
)
from visitcard_v289_producer_checkpoint import (
    verify_in_transaction as verify_checkpoint, PASS as CHECKPOINT_PASS,
    RECOVERY, MAX_CHECKPOINT_BYTES, _count,
)
from visitcard_v288_producer_journal import _history, _hash
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

MAX_PUBLICATIONS = 64
HISTORY_DOMAIN = b"PALACO-RIO-V291-PUBLICATION-HISTORY\x00"
PASS = "VERIFIED_PINNED_PUBLICATION_HISTORY_INFORMATIONAL_HOLD"


def history_pin(receipt_pins):
    if (type(receipt_pins) not in (tuple, list)
            or not 1 <= len(receipt_pins) <= MAX_PUBLICATIONS
            or not all(_pin(p) for p in receipt_pins)
            or len(set(receipt_pins)) != len(receipt_pins)):
        raise ValueError("invalid publication history")
    return _hash(HISTORY_DOMAIN + _canonical(list(receipt_pins)))


def _envelope(raw, limit):
    if type(raw) is not bytes or not 1 <= len(raw) <= limit:
        raise ValueError("invalid evidence bytes")
    result = json.loads(raw.decode("utf-8"))
    if type(result) is not dict or _canonical(result) != raw:
        raise ValueError("noncanonical evidence")
    return result


def verify_in_transaction(*, db, producer_id, registry_identity, checkpoints,
        expected_genesis_sha256, expected_history_sha256, expected_end_receipt_sha256,
        expected_publication_count, minimum_publication_count, trusted_prefix_sha256,
        minimum_journal_count, checkpoint_keys, checkpoint_roster_pin,
        publisher_keys, publisher_roster_pin):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "INVALID_PUBLICATION_HISTORY_RUNTIME"
        if (not all(_pin(p) for p in (producer_id, registry_identity,
                expected_genesis_sha256, expected_history_sha256,
                expected_end_receipt_sha256, trusted_prefix_sha256,
                checkpoint_roster_pin, publisher_roster_pin))
                or type(expected_publication_count) is not int
                or type(minimum_publication_count) is not int
                or not 1 <= minimum_publication_count <= expected_publication_count <= MAX_PUBLICATIONS
                or not _count(minimum_journal_count)
                or type(checkpoints) is not tuple
                or len(checkpoints) != expected_publication_count + 1
                or type(checkpoint_keys) is not dict or len(checkpoint_keys) != 2
                or type(publisher_keys) is not dict or len(publisher_keys) != 2):
            return False, "INVALID_PUBLICATION_HISTORY"
        ck, pk = dict(checkpoint_keys), dict(publisher_keys)
        if roster(ck) != checkpoint_roster_pin or roster(pk) != publisher_roster_pin:
            return False, "PUBLICATION_HISTORY_ROSTER_DIVERGENCE"
        if set(ck) & set(pk) or set(ck.values()) & set(pk.values()):
            return False, "PUBLICATION_HISTORY_WITNESS_REUSE"
        state = _history(db, producer_id, registry_identity)
        if state["policy"] is None:
            return False, "PUBLICATION_HISTORY_EMPTY_JOURNAL"
        producer_pins = state["revoked"] | {state["policy"]["key_sha256"]}
        if any(_hash(key) in producer_pins for key in (*ck.values(), *pk.values())):
            return False, "PUBLICATION_HISTORY_WITNESS_REUSE"
        rows = db.execute("SELECT previous_pin,current_pin,receipt_pin,"
            " CASE WHEN length(receipt)<=8192 THEN receipt ELSE NULL END FROM main."
            + TABLE + " LIMIT ?", (MAX_PUBLICATIONS + 1,)).fetchall()
        if len(rows) != expected_publication_count:
            return False, "PUBLICATION_HISTORY_COUNT_DIVERGENCE"
        by_previous = {row[0]: row for row in rows}
        if len(by_previous) != len(rows):
            return False, "PUBLICATION_HISTORY_FORK"
        cp = []
        for raw in checkpoints:
            envelope = _envelope(raw, MAX_CHECKPOINT_BYTES)
            count = envelope["payload"]["count"]
            if not _count(count) or (cp and count <= cp[-1][1]):
                return False, "PUBLICATION_HISTORY_CHECKPOINT_ORDER"
            cp.append((_hash(raw), count, raw))
        if cp[0][:2] != (expected_genesis_sha256, 1):
            return False, "PUBLICATION_HISTORY_GENESIS_DIVERGENCE"
        if cp[-1][1] < minimum_journal_count:
            return False, "PUBLICATION_HISTORY_JOURNAL_ROLLBACK"
        # Verify exact signed checkpoint subjects against their journal prefixes.
        # The final checkpoint must match the complete local journal.
        common = dict(db=db, producer_id=producer_id, registry_identity=registry_identity,
                      witness_keys=ck, expected_roster_sha256=checkpoint_roster_pin)
        for index, (pin, count, raw) in enumerate(cp):
            final = index == len(cp) - 1
            result = verify_checkpoint(**common, checkpoint_raw=raw,
                expected_checkpoint_sha256=pin, expected_count=count,
                minimum_count=minimum_journal_count if final else count)
            if result != ((True, CHECKPOINT_PASS) if final else (False, RECOVERY)):
                return False, "PUBLICATION_HISTORY_CHECKPOINT_DIVERGENCE"
        pins = []
        for old, new in zip(cp, cp[1:]):
            row = by_previous.pop(old[0], None)
            if row is None or row[1] != new[0] or not _pin(row[2]):
                return False, "PUBLICATION_HISTORY_LINK_DIVERGENCE"
            receipt = _envelope(row[3], MAX_RECEIPT_BYTES)
            expected = publication_subject(producer_id=producer_id,
                registry_identity=registry_identity, previous_pin=old[0],
                previous_count=old[1], current_pin=new[0], current_count=new[1],
                checkpoint_roster_pin=checkpoint_roster_pin, publisher_keys=pk)
            verify_envelope(receipt, row[2], pk, DOMAIN, expected)
            pins.append(row[2])
        if by_previous:
            return False, "PUBLICATION_HISTORY_UNCONNECTED_RECEIPT"
        if (history_pin(pins) != expected_history_sha256
                or pins[-1] != expected_end_receipt_sha256):
            return False, "PUBLICATION_HISTORY_ANCHOR_DIVERGENCE"
        if history_pin(pins[:minimum_publication_count]) != trusted_prefix_sha256:
            return False, "PUBLICATION_HISTORY_TRUSTED_PREFIX_DIVERGENCE"
        return True, PASS
    except ERRORS:
        return False, "INVALID_PUBLICATION_HISTORY"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_PUBLICATION_HISTORY_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_PUBLICATION_HISTORY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
