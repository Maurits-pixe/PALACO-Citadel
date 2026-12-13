"""RIO v28.8 durable producer journal, informational HOLD only.

One producer and registry per journal. External head and policy pins must
be authenticated by the caller. Local append-only controls are not protection
against a database administrator or restoration of an old database and pin.
"""
import hashlib
import hmac
import json
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v287_signed_producer_handoff import (
    verify_in_transaction as verify_signed, PASS as PRIOR_PASS, policy_bytes,
    statement, DOMAIN, POLICY, ZERO, MAX_POLICY_BYTES, MAX_WIRE_BYTES,
)
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

TABLE = "rio_v288_producer_journal"
MAX_EVENTS = 512
MAX_EVENT_BYTES = 8192
EVENT_DOMAIN = b"PALACO-RIO-V288-PRODUCER-JOURNAL\x00"
PASS = "PRODUCER_PACKAGE_RECORDED_INFORMATIONAL_HOLD"


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _policy(raw, expected_pin, producer_id, registry_identity):
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_POLICY_BYTES
            or not _pin(expected_pin)
            or not hmac.compare_digest(_hash(raw), expected_pin)):
        raise ValueError("policy pin")
    p = json.loads(raw.decode("utf-8"))
    if (type(p) is not dict or set(p) != {"format", "producer_id",
            "registry_identity", "key_sha256", "revision", "state"}
            or p["format"] != POLICY
            or p["producer_id"] != producer_id
            or p["registry_identity"] != registry_identity
            or policy_bytes(**{k: v for k, v in p.items() if k != "format"}) != raw):
        raise ValueError("invalid policy")
    return p


def _hex_bytes(text, length):
    if type(text) is not str or len(text) != length * 2:
        raise ValueError("invalid encoded bytes")
    raw = bytes.fromhex(text)
    if len(raw) != length or raw.hex() != text:
        raise ValueError("noncanonical encoded bytes")
    return raw


def _apply(state, event, producer_id, registry_identity):
    if type(event) is not dict:
        raise ValueError("invalid event")
    kind = event.get("kind")
    if kind == "POLICY":
        if set(event) != {"kind", "policy"}:
            raise ValueError("policy event shape")
        raw = _canonical(event["policy"])
        p = _policy(raw, _hash(raw), producer_id, registry_identity)
        old = state["policy"]
        if old is None:
            if p["state"] != "ACTIVE" or p["revision"] != 1:
                raise ValueError("invalid genesis policy")
        elif p["revision"] != old["revision"] + 1:
            raise ValueError("policy revision")
        elif old["state"] == "ACTIVE":
            if p["state"] != "REVOKED" or p["key_sha256"] != old["key_sha256"]:
                raise ValueError("active key must be revoked first")
        elif (p["state"] != "ACTIVE" or p["key_sha256"] in state["revoked"]):
            raise ValueError("revoked key reuse")
        if p["state"] == "REVOKED":
            state["revoked"].add(p["key_sha256"])
        state["policy"] = p
        return
    if kind != "PACKAGE" or set(event) != {"kind", "package_sha256",
            "sequence", "previous_sha256", "policy_sha256", "public_key", "signature"}:
        raise ValueError("package event shape")
    p = state["policy"]
    key = _hex_bytes(event["public_key"], 32)
    signature = _hex_bytes(event["signature"], 64)
    digest = event["package_sha256"]
    if (p is None or p["state"] != "ACTIVE"
            or _hash(key) != p["key_sha256"]
            or p["key_sha256"] in state["revoked"]
            or not _pin(digest) or digest == ZERO or digest in state["consumed"]
            or type(event["sequence"]) is not int
            or event["sequence"] != state["sequence"] + 1
            or event["previous_sha256"] != state["last_package"]
            or event["policy_sha256"] != _hash(_canonical(p))):
        raise ValueError("package replay or policy divergence")
    signed = statement(producer_id=producer_id, registry_identity=registry_identity,
        package_sha256=digest, policy_sha256=event["policy_sha256"],
        sequence=event["sequence"], previous_sha256=event["previous_sha256"])
    Ed25519PublicKey.from_public_bytes(key).verify(signature, DOMAIN + signed)
    state["consumed"].add(digest)
    state["sequence"] = event["sequence"]
    state["last_package"] = digest


def _event_pin(index, previous, raw):
    return _hash(EVENT_DOMAIN + index.to_bytes(8, "big") + bytes.fromhex(previous) + raw)


def _history(db, producer_id, registry_identity):
    if not db.in_transaction or not all(_pin(p) for p in (producer_id, registry_identity)):
        raise ValueError("journal runtime")
    rows = db.execute("SELECT seq, previous, CASE WHEN length(event)<=8192 "
        "THEN event ELSE NULL END, pin FROM main." + TABLE +
        " ORDER BY seq LIMIT ?", (MAX_EVENTS + 1,)).fetchall()
    if len(rows) > MAX_EVENTS:
        raise ValueError("journal capacity")
    state = dict(policy=None, revoked=set(), consumed=set(), sequence=0,
                 last_package=ZERO, head=ZERO, count=0)
    for index, (seq, previous, raw, pin) in enumerate(rows, 1):
        if (type(seq) is not int or seq != index or previous != state["head"]
                or type(raw) is not bytes or not 1 <= len(raw) <= MAX_EVENT_BYTES
                or not _pin(pin) or pin != _event_pin(index, previous, raw)):
            raise ValueError("journal integrity")
        event = json.loads(raw.decode("utf-8"))
        if _canonical(event) != raw:
            raise ValueError("noncanonical journal event")
        _apply(state, event, producer_id, registry_identity)
        state["head"], state["count"] = pin, index
    return state


def _append(db, state, event, producer_id, registry_identity):
    if state["count"] >= MAX_EVENTS:
        raise ValueError("journal capacity")
    _apply(state, event, producer_id, registry_identity)
    raw = _canonical(event)
    if not 1 <= len(raw) <= MAX_EVENT_BYTES:
        raise ValueError("journal event capacity")
    index = state["count"] + 1
    pin = _event_pin(index, state["head"], raw)
    db.execute("INSERT INTO main." + TABLE + " VALUES(?,?,?,?)",
               (index, state["head"], raw, pin))
    state["count"], state["head"] = index, pin
    if _history(db, producer_id, registry_identity) != state:
        raise ValueError("journal readback divergence")
    return pin


def _runtime(db, producer_id, registry_identity, expected_head):
    return (type(db) is sqlite3.Connection and not db.in_transaction
            and all(_pin(p) for p in (producer_id, registry_identity, expected_head)))


def _refuse(reason):
    return False, reason, None


def initialize(*, db, producer_id, registry_identity, policy_raw, expected_policy_sha256):
    if not _runtime(db, producer_id, registry_identity, ZERO):
        return _refuse("INVALID_PRODUCER_JOURNAL_RUNTIME")
    try:
        p = _policy(policy_raw, expected_policy_sha256, producer_id, registry_identity)
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS main." + TABLE +
            " (seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 512),"
            " previous TEXT NOT NULL, event BLOB NOT NULL CHECK(length(event) BETWEEN 1 AND 8192),"
            " pin TEXT NOT NULL UNIQUE)")
        for action in ("UPDATE", "DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v288_no_" + action.lower() +
                " BEFORE " + action + " ON " + TABLE +
                " BEGIN SELECT RAISE(ABORT,'append only'); END")
        state = _history(db, producer_id, registry_identity)
        if state["count"]:
            return _refuse("PRODUCER_JOURNAL_ALREADY_INITIALIZED")
        pin = _append(db, state, dict(kind="POLICY", policy=p), producer_id, registry_identity)
        db.commit()
        return True, "PRODUCER_JOURNAL_INITIALIZED_HOLD", pin
    except ERRORS:
        return _refuse("INVALID_PRODUCER_JOURNAL")
    finally:
        if db.in_transaction:
            db.rollback()


def update_policy(*, db, producer_id, registry_identity, expected_head,
                  policy_raw, expected_policy_sha256):
    if not _runtime(db, producer_id, registry_identity, expected_head):
        return _refuse("INVALID_PRODUCER_JOURNAL_RUNTIME")
    try:
        p = _policy(policy_raw, expected_policy_sha256, producer_id, registry_identity)
        db.execute("BEGIN IMMEDIATE")
        state = _history(db, producer_id, registry_identity)
        if not state["count"] or state["head"] != expected_head:
            return _refuse("PRODUCER_JOURNAL_HEAD_DIVERGENCE")
        pin = _append(db, state, dict(kind="POLICY", policy=p), producer_id, registry_identity)
        db.commit()
        return True, "PRODUCER_POLICY_RECORDED_HOLD", pin
    except ERRORS:
        return _refuse("INVALID_PRODUCER_JOURNAL")
    finally:
        if db.in_transaction:
            db.rollback()


def consume(*, db, producer_id, registry_identity, expected_head, raw,
            expected_sha256, public_key, signature):
    if not _runtime(db, producer_id, registry_identity, expected_head):
        return _refuse("INVALID_PRODUCER_JOURNAL_RUNTIME")
    try:
        if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_WIRE_BYTES
                or not _pin(expected_sha256) or expected_sha256 == ZERO
                or type(public_key) is not bytes or len(public_key) != 32
                or type(signature) is not bytes or len(signature) != 64):
            return _refuse("INVALID_PRODUCER_PACKAGE")
        db.execute("BEGIN IMMEDIATE")
        state = _history(db, producer_id, registry_identity)
        if not state["count"] or state["head"] != expected_head:
            return _refuse("PRODUCER_JOURNAL_HEAD_DIVERGENCE")
        p = state["policy"]
        if p["state"] != "ACTIVE":
            return _refuse("PRODUCER_KEY_REVOKED")
        if expected_sha256 in state["consumed"]:
            return _refuse("PRODUCER_PACKAGE_REPLAY")
        if state["count"] >= MAX_EVENTS:
            return _refuse("PRODUCER_JOURNAL_CAPACITY")
        policy_raw = _canonical(p)
        policy_pin = _hash(policy_raw)
        sequence = state["sequence"] + 1
        previous = state["last_package"]
        result = verify_signed(db=db, raw=raw, expected_sha256=expected_sha256,
            policy_raw=policy_raw, expected_policy_sha256=policy_pin,
            minimum_policy_revision=p["revision"], expected_producer_id=producer_id,
            expected_registry_identity=registry_identity, public_key=public_key,
            expected_sequence=sequence, expected_previous_sha256=previous, signature=signature)
        if result != (True, PRIOR_PASS):
            return _refuse(result[1])
        event = dict(kind="PACKAGE", package_sha256=expected_sha256, sequence=sequence,
            previous_sha256=previous, policy_sha256=policy_pin,
            public_key=public_key.hex(), signature=signature.hex())
        pin = _append(db, state, event, producer_id, registry_identity)
        db.commit()
        return True, PASS, pin
    except ERRORS:
        return _refuse("INVALID_PRODUCER_JOURNAL")
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
