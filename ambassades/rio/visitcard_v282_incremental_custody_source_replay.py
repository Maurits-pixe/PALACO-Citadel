"""RIO v28.2 incremental historical custody replay, informational HOLD only.

Canonical JSON list SHA-256 commitments are unchanged. Only the historical
subject reconstruction is incremental; upstream verification stays intact.
Stable caller inputs and a dedicated SQLite connection remain required.
"""
import hashlib
import sqlite3

from visitcard_v280_rotated_custody_continuity import verify_in_transaction as verify_continuity
from visitcard_v281_historical_custody_source_replay import MAX_PREFIXES, MAX_SOURCE_BYTES
from visitcard_v278_rotated_publication_custody import SCOPE
from visitcard_v173_state_transition import roster
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

PASS = "VERIFIED_INCREMENTAL_CUSTODY_SOURCE_REPLAY_INFORMATIONAL_HOLD"
FIELDS = ("anchor_sha256", "history_sha256", "end_sha256",
          "succession_history_sha256", "transition_roster_sha256",
          "checkpoint_roster_sha256")


def _prefix_commitments(records):
    """Yield (array prefix hash, last record hash) without rehashing prefixes."""
    if type(records) is not list:
        raise ValueError("invalid records")
    state = hashlib.sha256(b"[")
    for index, record in enumerate(records):
        raw = _canonical(record)
        if index:
            state.update(b",")
        state.update(raw)
        closed = state.copy()
        closed.update(b"]")
        yield closed.hexdigest(), hashlib.sha256(raw).hexdigest()


def _subjects(*, identity, receipts, checkpoints, keys_a, keys_b):
    if (not _pin(identity) or type(receipts) is not list
            or type(checkpoints) is not list
            or not 1 <= len(receipts) == len(checkpoints) <= MAX_PREFIXES):
        raise ValueError("invalid source")
    ra, rb = roster(keys_a), roster(keys_b)
    for index, ((rh, re), (ch, ce)) in enumerate(zip(
            _prefix_commitments(receipts), _prefix_commitments(checkpoints)), 1):
        p = receipts[index - 1]["payload"]
        cp = checkpoints[index - 1]["payload"]
        if (p["registry_identity"] != identity or cp["registry_identity"] != identity
                or p["checkpoint_sha256"] != ce
                or type(p["sequence"]) is not int or p["sequence"] != index
                or type(cp["sequence"]) is not int or cp["sequence"] != index
                or any(p[k] != cp[k] or not _pin(p[k]) for k in FIELDS)
                or not _pin(p["publication_roster_sha256"])):
            raise ValueError("invalid historical binding")
        common = dict({k: p[k] for k in FIELDS}, version=1, scope=SCOPE,
                      registry_identity=identity, count=index,
                      publication_history_sha256=rh, publication_end_sha256=re,
                      checkpoint_history_sha256=ch, checkpoint_end_sha256=ce,
                      publication_roster_sha256=p["publication_roster_sha256"], go13="HOLD")
        yield (dict(common, observer="A", observer_roster_sha256=ra),
               dict(common, observer="B", observer_roster_sha256=rb))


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
        total = 0
        for records in (receipts, checkpoints, history):
            for record in records:
                total += len(_canonical(record))
                if total > MAX_SOURCE_BYTES:
                    return False, "CUSTODY_SOURCE_REPLAY_BYTE_LIMIT"
        result = verify_continuity(db=db, **config)
        if result != (True, "VERIFIED_ROTATED_CUSTODY_CONTINUITY_INFORMATIONAL_HOLD"):
            return result
        for pair, (a, b) in zip(history, _subjects(identity=config["identity"],
                receipts=receipts, checkpoints=checkpoints,
                keys_a=config["keys_a"], keys_b=config["keys_b"])):
            if (_canonical(pair["a"]["payload"]) != _canonical(a)
                    or _canonical(pair["b"]["payload"]) != _canonical(b)):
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
