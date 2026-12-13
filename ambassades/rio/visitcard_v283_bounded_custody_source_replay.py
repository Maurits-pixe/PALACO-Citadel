"""RIO v28.3 bounded streaming preflight; informational HOLD only."""
import json
import math
import sqlite3

from visitcard_v282_incremental_custody_source_replay import (
    verify_in_transaction as verify_incremental, PASS as PRIOR_PASS,
    MAX_PREFIXES, MAX_SOURCE_BYTES,
)
from visitcard_v266_anchor_ledger import ERRORS

MAX_DEPTH = 32
MAX_NODES = 200000
MAX_CONTAINER = 8192
MAX_STRING_CHARS = 65536
MAX_INTEGER_BITS = 4096
PASS = "VERIFIED_BOUNDED_CUSTODY_SOURCE_REPLAY_INFORMATIONAL_HOLD"


class EvidenceLimit(ValueError):
    pass


def _measure(groups):
    """Count canonical record bytes without joining encoder chunks."""
    encoder = json.JSONEncoder(ensure_ascii=False, sort_keys=True,
                               separators=(",", ":"), allow_nan=False)
    nodes = size = 0

    def visit(value, depth):
        nonlocal nodes
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            raise EvidenceLimit("structure budget")
        kind = type(value)
        if kind is dict:
            if len(value) > MAX_CONTAINER:
                raise EvidenceLimit("container budget")
            for key, child in value.items():
                if type(key) is not str:
                    raise ValueError("invalid JSON key")
                visit(key, depth + 1)
                visit(child, depth + 1)
        elif kind is list:
            if len(value) > MAX_CONTAINER:
                raise EvidenceLimit("container budget")
            for child in value:
                visit(child, depth + 1)
        elif kind is str:
            if len(value) > MAX_STRING_CHARS:
                raise EvidenceLimit("string budget")
        elif kind is int:
            if value.bit_length() > MAX_INTEGER_BITS:
                raise EvidenceLimit("integer budget")
        elif kind is float:
            if not math.isfinite(value):
                raise ValueError("nonfinite JSON")
        elif kind is not bool and value is not None:
            raise ValueError("unsupported JSON value")

    for group in groups:
        for record in group:
            visit(record, 0)
            for chunk in encoder.iterencode(record):
                size += len(chunk.encode("utf-8"))
                if size > MAX_SOURCE_BYTES:
                    raise EvidenceLimit("canonical byte budget")
    return size


def verify_in_transaction(*, db, **config):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
        history = config["history"]
        previous = config["previous_history"]
        source = config["source_config"]
        if type(source) is not dict:
            return False, "INVALID_BOUNDED_CUSTODY_SOURCE_REPLAY"
        publication = source["publication_config"]
        if type(publication) is not dict or type(publication["checkpoint_config"]) is not dict:
            return False, "INVALID_BOUNDED_CUSTODY_SOURCE_REPLAY"
        receipts = publication["receipts"]
        checkpoints = publication["checkpoint_config"]["checkpoints"]
        if (type(history) is not list or type(previous) is not list
                or type(receipts) is not list or type(checkpoints) is not list
                or not 1 <= len(history) == len(receipts) == len(checkpoints) <= MAX_PREFIXES
                or len(previous) > len(history)):
            return False, "CUSTODY_SOURCE_REPLAY_COUNT_OR_LIMIT"
        _measure((receipts, checkpoints, history))
        _measure((previous, [source["observer_a"], source["observer_b"]]))
        result = verify_incremental(db=db, **config)
        if result != (True, PRIOR_PASS):
            return result
        return True, PASS
    except EvidenceLimit:
        return False, "CUSTODY_STREAMING_EVIDENCE_LIMIT"
    except ERRORS:
        return False, "INVALID_BOUNDED_CUSTODY_SOURCE_REPLAY"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_BOUNDED_CUSTODY_SOURCE_REPLAY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
