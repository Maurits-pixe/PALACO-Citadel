"""RIO v28.6 immutable producer handoff, informational HOLD only."""
import hashlib
import hmac
import json
import math
import sqlite3

from visitcard_v285_consistent_custody_source_replay import (
    _capture_consistent, verify_in_transaction as verify_consistent, PASS as PRIOR_PASS,
)
from visitcard_v284_isolated_custody_source_replay import (
    _freeze, _thaw, CaptureLimit, MAX_CAPTURE_DEPTH, MAX_CAPTURE_NODES,
    MAX_CONTAINER, MAX_STRING_CHARS, MAX_INTEGER_BITS, MAX_BYTES_VALUE,
)
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS

FORMAT = "PALACO-RIO-V286-IMMUTABLE-HANDOFF"
MAX_WIRE_BYTES = 16 * 1024 * 1024
MAX_WIRE_DEPTH = 3 * MAX_CAPTURE_DEPTH + 4
MAX_WIRE_TOKENS = 4 * MAX_CAPTURE_NODES + 16
PASS = "VERIFIED_PINNED_IMMUTABLE_CUSTODY_HANDOFF_INFORMATIONAL_HOLD"


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _wire(node):
    tag, value = node
    if tag == "scalar":
        kind = type(value)
        if value is None:
            return ["n"]
        if kind is bool:
            return ["b", "1" if value else "0"]
        if kind is int:
            return ["i", str(value)]
        if kind is float:
            return ["f", value.hex()]
        if kind is bytes:
            return ["y", value.hex()]
        if kind is str:
            return ["s", value]
        raise ValueError("invalid scalar")
    if tag == "dict":
        return ["d", [[key[1], _wire(child)] for key, child in value]]
    tags = {"list": "l", "tuple": "t", "set": "e", "frozenset": "r"}
    items = [_wire(child) for child in value]
    if tag in ("set", "frozenset"):
        items.sort(key=_canonical)
    return [tags[tag], items]


def _serialize(frozen):
    raw = _canonical([FORMAT, _wire(frozen)])
    if len(raw) > MAX_WIRE_BYTES:
        raise CaptureLimit("wire byte budget")
    return raw


def create_handoff(config):
    """Stable producer only: matching reads do not prove atomic capture."""
    raw = _serialize(_capture_consistent(config))
    return raw, hashlib.sha256(raw).hexdigest()


def _preflight(raw):
    # Bound nesting and structural token count before allocating parsed JSON.
    depth = tokens = 0
    quoted = escaped = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
            continue
        if byte == 34:
            quoted = True
            tokens += 1
        elif byte in (91, 123):
            depth += 1
            tokens += 1
            if depth > MAX_WIRE_DEPTH:
                raise CaptureLimit("wire depth")
        elif byte in (93, 125):
            depth -= 1
            if depth < 0:
                raise ValueError("wire nesting")
        elif byte in (44, 58):
            tokens += 1
        if tokens > MAX_WIRE_TOKENS:
            raise CaptureLimit("wire token budget")
    if quoted or depth:
        raise ValueError("incomplete wire")


def _reject_json(value):
    raise ValueError("unsupported JSON token")


def _decode(raw):
    _preflight(raw)
    root = json.loads(raw.decode("utf-8"), parse_int=_reject_json,
                      parse_float=_reject_json, parse_constant=_reject_json,
                      object_pairs_hook=_reject_json)
    if type(root) is not list or len(root) != 2 or root[0] != FORMAT:
        raise ValueError("wire format")
    nodes = 0

    def decode(node, depth):
        nonlocal nodes
        nodes += 1
        if nodes > MAX_CAPTURE_NODES or depth > MAX_CAPTURE_DEPTH:
            raise CaptureLimit("decoded structure budget")
        if type(node) is not list or not node or type(node[0]) is not str:
            raise ValueError("wire node")
        tag = node[0]
        if tag == "n" and len(node) == 1:
            return None
        if len(node) != 2:
            raise ValueError("wire arity")
        value = node[1]
        if tag in ("s", "b", "i", "f", "y"):
            if type(value) is not str:
                raise ValueError("wire scalar")
            if tag == "s":
                if len(value) > MAX_STRING_CHARS:
                    raise CaptureLimit("wire string")
                return value
            if tag == "b":
                if value not in ("0", "1"):
                    raise ValueError("wire bool")
                return value == "1"
            if tag == "i":
                if len(value) > 1235:
                    raise CaptureLimit("wire integer")
                number = int(value)
                if number.bit_length() > MAX_INTEGER_BITS:
                    raise CaptureLimit("wire integer")
                return number
            if tag == "f":
                if len(value) > 64:
                    raise CaptureLimit("wire float")
                number = float.fromhex(value)
                if not math.isfinite(number):
                    raise ValueError("wire float")
                return number
            if len(value) > 2 * MAX_BYTES_VALUE:
                raise CaptureLimit("wire bytes")
            return bytes.fromhex(value)
        if type(value) is not list or len(value) > MAX_CONTAINER:
            raise CaptureLimit("wire container")
        if tag == "d":
            result = {}
            for pair in value:
                if (type(pair) is not list or len(pair) != 2
                        or type(pair[0]) is not str or pair[0] in result):
                    raise ValueError("wire dictionary entry")
                if len(pair[0]) > MAX_STRING_CHARS:
                    raise CaptureLimit("wire key")
                result[pair[0]] = decode(pair[1], depth + 1)
            return result
        if tag not in ("l", "t", "e", "r"):
            raise ValueError("wire tag")
        items = [decode(child, depth + 1) for child in value]
        if tag == "l":
            return items
        if tag == "t":
            return tuple(items)
        if any(type(child) not in (str, bytes) for child in items):
            raise ValueError("wire set member")
        result = set(items)
        if len(result) != len(items):
            raise ValueError("duplicate wire set member")
        return result if tag == "e" else frozenset(result)

    private = decode(root[1], 0)
    # Reuse all capture limits and refuse any alternate/noncanonical encoding.
    frozen = _freeze(private)
    if _serialize(frozen) != raw:
        raise ValueError("noncanonical wire")
    return _thaw(frozen)


def verify_in_transaction(*, db, raw, expected_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
        if type(raw) is not bytes or not _pin(expected_sha256):
            return False, "INVALID_IMMUTABLE_CUSTODY_HANDOFF"
        if not 1 <= len(raw) <= MAX_WIRE_BYTES:
            return False, "CUSTODY_HANDOFF_LIMIT"
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256):
            return False, "CUSTODY_HANDOFF_PIN_DIVERGENCE"
        private = _decode(raw)
        result = verify_consistent(db=db, **private)
        if result != (True, PRIOR_PASS):
            return result
        return True, PASS
    except CaptureLimit:
        return False, "CUSTODY_HANDOFF_LIMIT"
    except ERRORS:
        return False, "INVALID_IMMUTABLE_CUSTODY_HANDOFF"


def inspect(*, db, raw, expected_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, raw=raw, expected_sha256=expected_sha256)
    except ERRORS:
        return False, "INVALID_IMMUTABLE_CUSTODY_HANDOFF"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
