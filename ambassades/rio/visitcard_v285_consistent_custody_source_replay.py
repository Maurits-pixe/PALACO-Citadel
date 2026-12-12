"""RIO v28.5 two-pass consistency guard; informational HOLD only.

Detects differences between bounded captures. Not a linearizable snapshot
of arbitrary concurrently mutating Python objects: ABA and identical torn
reads can escape detection. A cooperative stable producer is still needed.
"""
import sqlite3

from visitcard_v284_isolated_custody_source_replay import (
    _freeze, _thaw, CaptureLimit,
    verify_in_transaction as verify_isolated, PASS as PRIOR_PASS,
)
from visitcard_v266_anchor_ledger import ERRORS

PASS = "VERIFIED_CONSISTENT_CUSTODY_SOURCE_REPLAY_INFORMATIONAL_HOLD"


class CaptureDivergence(ValueError):
    pass


def _same(left, right):
    """Exact typed equality; never conflate bool/int or signed zero."""
    lt, lv = left
    rt, rv = right
    if lt != rt:
        return False
    if lt == "scalar":
        if type(lv) is not type(rv):
            return False
        return lv.hex() == rv.hex() if type(lv) is float else lv == rv
    if len(lv) != len(rv):
        return False
    if lt == "dict":
        # Conservative: differing insertion order is also a refusal.
        return all(_same(lk, rk) and _same(lc, rc)
                   for (lk, lc), (rk, rc) in zip(lv, rv))
    if lt in ("set", "frozenset"):
        # v28.4 permits only exact bytes/str members in these containers.
        return frozenset(lv) == frozenset(rv)
    if lt in ("list", "tuple"):
        return all(_same(a, b) for a, b in zip(lv, rv))
    raise ValueError("invalid internal capture tag")


def _capture_consistent(config):
    try:
        first = _freeze(config)
        second = _freeze(config)
    except RuntimeError as exc:
        # Capture iterator invalidation or other runtime failure: fail closed.
        raise CaptureDivergence("capture interrupted") from exc
    if not _same(first, second):
        raise CaptureDivergence("capture differs")
    return first


def verify_in_transaction(*, db, **config):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
        frozen = _capture_consistent(config)
        private = _thaw(frozen)
        result = verify_isolated(db=db, **private)
        if result != (True, PRIOR_PASS):
            return result
        return True, PASS
    except CaptureLimit:
        return False, "CUSTODY_CAPTURE_LIMIT"
    except CaptureDivergence:
        return False, "CUSTODY_CAPTURE_DIVERGENCE"
    except ERRORS:
        return False, "INVALID_CONSISTENT_CUSTODY_SOURCE_REPLAY"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_CONSISTENT_CUSTODY_SOURCE_REPLAY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
