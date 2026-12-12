"""RIO v28.1 historical custody subject replay, informational only.

Recompute both historical custody subjects against the exact prefixes of
the source histories authenticated by v28.0/v27.8. Stable caller-owned
inputs and a dedicated SQLite connection are required.
"""
import sqlite3

from visitcard_v280_rotated_custody_continuity import verify_in_transaction as verify_continuity
from visitcard_v278_rotated_publication_custody import subject
from visitcard_v266_anchor_ledger import ERRORS, MAX_RECORDS
from visitcard_witness_enrollment import _canonical

MAX_PREFIXES = min(128, MAX_RECORDS)
MAX_SOURCE_BYTES = 2 * 1024 * 1024
PASS = "VERIFIED_HISTORICAL_CUSTODY_SOURCE_REPLAY_INFORMATIONAL_HOLD"


def verify_in_transaction(*, db, **config):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
        history = config["history"]
        publication = config["source_config"]["publication_config"]
        receipts = publication["receipts"]
        checkpoints = publication["checkpoint_config"]["checkpoints"]
        if (type(history) is not list or type(receipts) is not list
                or type(checkpoints) is not list
                or not 1 <= len(history) == len(receipts) == len(checkpoints) <= MAX_PREFIXES):
            return False, "CUSTODY_SOURCE_REPLAY_COUNT_OR_LIMIT"
        # Bound the repeated canonical prefix work before doing cryptographic replay.
        total = 0
        for records in (receipts, checkpoints, history):
            for record in records:
                total += len(_canonical(record))
                if total > MAX_SOURCE_BYTES:
                    return False, "CUSTODY_SOURCE_REPLAY_BYTE_LIMIT"
        result = verify_continuity(db=db, **config)
        if result != (True, "VERIFIED_ROTATED_CUSTODY_CONTINUITY_INFORMATIONAL_HOLD"):
            return result
        for seq, pair in enumerate(history, 1):
            common = dict(identity=config["identity"], receipts=receipts[:seq],
                          checkpoints=checkpoints[:seq])
            for role, field, keys in (("A", "a", config["keys_a"]),
                                      ("B", "b", config["keys_b"])):
                expected = subject(**common, observer=role, observer_keys=keys)
                # Compare exact canonical bytes; Python equality conflates bool/int.
                if _canonical(pair[field]["payload"]) != _canonical(expected):
                    return False, "CUSTODY_HISTORICAL_SOURCE_DIVERGENCE"
        return True, PASS
    except ERRORS:
        return False, "INVALID_HISTORICAL_CUSTODY_SOURCE_REPLAY"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_HISTORICAL_CUSTODY_SOURCE_REPLAY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
