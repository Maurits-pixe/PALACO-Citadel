"""RIO v28.4 isolated immutable evidence capture, informational HOLD only.

The caller must keep inputs stable during capture. After capture, the
bounded verifier receives only a private reconstruction of frozen data.
The SQLite connection is intentionally not copied.
"""
import math
import sqlite3

from visitcard_v283_bounded_custody_source_replay import (
    verify_in_transaction as verify_bounded, PASS as PRIOR_PASS,
    MAX_CONTAINER, MAX_STRING_CHARS, MAX_INTEGER_BITS,
)
from visitcard_v266_anchor_ledger import ERRORS

MAX_CAPTURE_DEPTH = 48
MAX_CAPTURE_NODES = 400000
MAX_CAPTURE_SCALAR_BYTES = 16 * 1024 * 1024
MAX_BYTES_VALUE = 65536
PASS = "VERIFIED_ISOLATED_CUSTODY_SOURCE_REPLAY_INFORMATIONAL_HOLD"


class CaptureLimit(ValueError):
    pass


def _freeze(config):
    """Build a tagged immutable tree without invoking arbitrary copy hooks."""
    nodes = size = 0

    def charge(amount):
        nonlocal size
        size += amount
        if size > MAX_CAPTURE_SCALAR_BYTES:
            raise CaptureLimit("capture scalar budget")

    def capture(value, depth):
        nonlocal nodes
        nodes += 1
        if nodes > MAX_CAPTURE_NODES or depth > MAX_CAPTURE_DEPTH:
            raise CaptureLimit("capture structure budget")
        kind = type(value)
        if kind is str:
            if len(value) > MAX_STRING_CHARS:
                raise CaptureLimit("capture string budget")
            charge(len(value.encode("utf-8")))
            return ("scalar", value)
        if kind is bytes:
            if len(value) > MAX_BYTES_VALUE:
                raise CaptureLimit("capture bytes budget")
            charge(len(value))
            return ("scalar", value)
        if kind is int:
            if value.bit_length() > MAX_INTEGER_BITS:
                raise CaptureLimit("capture integer budget")
            charge(len(str(value)))
            return ("scalar", value)
        if kind is float:
            if not math.isfinite(value):
                raise ValueError("nonfinite scalar")
            charge(8)
            return ("scalar", value)
        if kind is bool or value is None:
            charge(1)
            return ("scalar", value)
        if kind not in (dict, list, tuple, set, frozenset):
            raise ValueError("unsupported capture type")
        if len(value) > MAX_CONTAINER:
            raise CaptureLimit("capture container budget")
        if kind is dict:
            entries = []
            for key, child in value.items():
                if type(key) is not str:
                    raise ValueError("invalid configuration key")
                entries.append((capture(key, depth + 1), capture(child, depth + 1)))
            return ("dict", tuple(entries))
        if kind in (set, frozenset):
            if any(type(child) not in (str, bytes) for child in value):
                raise ValueError("invalid reserved roster member")
        return (kind.__name__, tuple(capture(child, depth + 1) for child in value))

    if type(config) is not dict:
        raise ValueError("invalid configuration")
    return capture(config, 0)


def _thaw(node):
    tag, value = node
    if tag == "scalar":
        return value
    if tag == "dict":
        return {_thaw(key): _thaw(child) for key, child in value}
    if tag == "list":
        return [_thaw(child) for child in value]
    if tag == "tuple":
        return tuple(_thaw(child) for child in value)
    if tag == "set":
        return {_thaw(child) for child in value}
    if tag == "frozenset":
        return frozenset(_thaw(child) for child in value)
    raise ValueError("invalid internal snapshot tag")


def verify_in_transaction(*, db, **config):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
        frozen = _freeze(config)
        private = _thaw(frozen)
        result = verify_bounded(db=db, **private)
        if result != (True, PRIOR_PASS):
            return result
        return True, PASS
    except CaptureLimit:
        return False, "CUSTODY_CAPTURE_LIMIT"
    except ERRORS:
        return False, "INVALID_ISOLATED_CUSTODY_SOURCE_REPLAY"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_ISOLATED_CUSTODY_SOURCE_REPLAY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
