"""RIO v28.9 externally pinned producer journal checkpoint inspection.

A signed checkpoint authenticates one exact local prefix relative to trusted
external pins. A later local suffix is NOT independently authenticated.
No publication, automatic recovery, mutation or execution permission.
"""
import json
import sqlite3

from visitcard_v288_producer_journal import (
    TABLE, MAX_EVENTS, MAX_EVENT_BYTES, ZERO, _history, _apply, _event_pin, _hash,
)
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V289-PRODUCER-JOURNAL-CHECKPOINT\x00"
SCOPE = "RIO-V28.9-PRODUCER-JOURNAL-CHECKPOINT"
MAX_CHECKPOINT_BYTES = 8192
PASS = "VERIFIED_EXTERNAL_PRODUCER_CHECKPOINT_INFORMATIONAL_HOLD"
RECOVERY = "PRODUCER_JOURNAL_LOCAL_SUFFIX_REQUIRES_PUBLICATION"


def _count(value):
    return type(value) is int and 1 <= value <= MAX_EVENTS


def subject(*, producer_id, registry_identity, state, witness_keys):
    if (not all(_pin(p) for p in (producer_id, registry_identity, state["head"],
                                  state["last_package"]))
            or not _count(state["count"])
            or state["policy"]["producer_id"] != producer_id
            or state["policy"]["registry_identity"] != registry_identity
            or type(state["sequence"]) is not int
            or not 0 <= state["sequence"] < state["count"]):
        raise ValueError("invalid checkpoint state")
    return dict(version=1, scope=SCOPE, producer_id=producer_id,
        registry_identity=registry_identity, count=state["count"],
        journal_head_sha256=state["head"], package_sequence=state["sequence"],
        last_package_sha256=state["last_package"],
        policy_sha256=_hash(_canonical(state["policy"])),
        revoked_keys_sha256=_hash(_canonical(sorted(state["revoked"]))),
        consumed_packages_sha256=_hash(_canonical(sorted(state["consumed"]))),
        witness_roster_sha256=roster(witness_keys), go13="HOLD")


def _prefix(db, producer_id, registry_identity, count):
    rows = db.execute("SELECT seq, previous, CASE WHEN length(event)<=8192 "
        "THEN event ELSE NULL END, pin FROM main." + TABLE +
        " WHERE seq<=? ORDER BY seq LIMIT ?", (count, count + 1)).fetchall()
    if len(rows) != count:
        raise ValueError("checkpoint prefix missing")
    state = dict(policy=None, revoked=set(), consumed=set(), sequence=0,
                 last_package=ZERO, head=ZERO, count=0)
    for index, (seq, previous, raw, pin) in enumerate(rows, 1):
        if (type(seq) is not int or seq != index or previous != state["head"]
                or type(raw) is not bytes or not 1 <= len(raw) <= MAX_EVENT_BYTES
                or not _pin(pin) or pin != _event_pin(index, previous, raw)):
            raise ValueError("invalid checkpoint prefix")
        event = json.loads(raw.decode("utf-8"))
        if _canonical(event) != raw:
            raise ValueError("noncanonical checkpoint prefix")
        _apply(state, event, producer_id, registry_identity)
        state["head"], state["count"] = pin, index
    return state


def verify_in_transaction(*, db, producer_id, registry_identity, checkpoint_raw,
        expected_checkpoint_sha256, expected_count, minimum_count,
        witness_keys, expected_roster_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "INVALID_PRODUCER_CHECKPOINT_RUNTIME"
        if (not all(_pin(p) for p in (producer_id, registry_identity,
                expected_checkpoint_sha256, expected_roster_sha256))
                or not _count(expected_count) or not _count(minimum_count)
                or type(checkpoint_raw) is not bytes
                or not 1 <= len(checkpoint_raw) <= MAX_CHECKPOINT_BYTES
                or type(witness_keys) is not dict or len(witness_keys) != 2):
            return False, "INVALID_PRODUCER_CHECKPOINT"
        if expected_count < minimum_count:
            return False, "PRODUCER_CHECKPOINT_ROLLBACK"
        keys = dict(witness_keys)
        if roster(keys) != expected_roster_sha256:
            return False, "PRODUCER_CHECKPOINT_ROSTER_DIVERGENCE"
        if _hash(checkpoint_raw) != expected_checkpoint_sha256:
            return False, "PRODUCER_CHECKPOINT_PIN_DIVERGENCE"
        envelope = json.loads(checkpoint_raw.decode("utf-8"))
        if _canonical(envelope) != checkpoint_raw:
            return False, "INVALID_PRODUCER_CHECKPOINT"
        # Full replay validates all local events. It does not confer external
        # trust on events beyond the independently pinned prefix.
        current = _history(db, producer_id, registry_identity)
        if current["count"] < expected_count:
            return False, "PRODUCER_JOURNAL_ROLLBACK"
        producer_keys = current["revoked"] | {current["policy"]["key_sha256"]}
        if any(_hash(key) in producer_keys for key in keys.values()):
            return False, "PRODUCER_CHECKPOINT_WITNESS_REUSE"
        prefix = current if current["count"] == expected_count else _prefix(
            db, producer_id, registry_identity, expected_count)
        expected = subject(producer_id=producer_id, registry_identity=registry_identity,
                           state=prefix, witness_keys=keys)
        verify_envelope(envelope, expected_checkpoint_sha256, keys, DOMAIN, expected)
        if current["count"] != expected_count:
            return False, RECOVERY
        return True, PASS
    except ERRORS:
        return False, "INVALID_PRODUCER_CHECKPOINT"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_PRODUCER_CHECKPOINT_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_PRODUCER_CHECKPOINT"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
