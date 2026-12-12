"""RIO v28.7 signed producer handoff; informational HOLD only.

All expected pins, identity, sequence and predecessor are caller-held trust
inputs. No durable replay consumption or external identity enrollment.
"""
import hashlib
import hmac
import json
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v286_immutable_custody_handoff import (
    verify_in_transaction as verify_handoff, _decode, MAX_WIRE_BYTES,
    PASS as PRIOR_PASS,
)
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V287-PRODUCER-HANDOFF\x00"
POLICY = "RIO-V28.7-PRODUCER-POLICY"
SCOPE = "RIO-V28.7-SIGNED-HANDOFF"
ZERO = "0" * 64
MAX_SEQUENCE = (1 << 53) - 1
MAX_POLICY_BYTES = 2048
PASS = "VERIFIED_SIGNED_PRODUCER_HANDOFF_INFORMATIONAL_HOLD"


def _counter(value):
    return type(value) is int and 1 <= value <= MAX_SEQUENCE


def policy_bytes(*, producer_id, registry_identity, key_sha256, revision, state):
    if (not all(_pin(p) for p in (producer_id, registry_identity, key_sha256))
            or not _counter(revision) or type(state) is not str
            or state not in ("ACTIVE", "REVOKED")):
        raise ValueError("invalid producer policy")
    return _canonical(dict(format=POLICY, producer_id=producer_id,
        registry_identity=registry_identity, key_sha256=key_sha256,
        revision=revision, state=state))


def statement(*, producer_id, registry_identity, package_sha256,
              policy_sha256, sequence, previous_sha256):
    if (not all(_pin(p) for p in (producer_id, registry_identity, package_sha256,
                                  policy_sha256, previous_sha256))
            or not _counter(sequence) or (sequence == 1) != (previous_sha256 == ZERO)):
        raise ValueError("invalid producer statement")
    return _canonical(dict(scope=SCOPE, producer_id=producer_id,
        registry_identity=registry_identity, package_sha256=package_sha256,
        policy_sha256=policy_sha256, sequence=sequence,
        previous_sha256=previous_sha256, go13="HOLD"))


def verify_in_transaction(*, db, raw, expected_sha256, policy_raw,
        expected_policy_sha256, minimum_policy_revision, expected_producer_id,
        expected_registry_identity, public_key, expected_sequence,
        expected_previous_sha256, signature):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
        if (type(raw) is not bytes or type(policy_raw) is not bytes
                or type(public_key) is not bytes or len(public_key) != 32
                or type(signature) is not bytes or len(signature) != 64
                or not _counter(minimum_policy_revision)
                or not _counter(expected_sequence)
                or not all(_pin(p) for p in (expected_sha256, expected_policy_sha256,
                    expected_producer_id, expected_registry_identity, expected_previous_sha256))):
            return False, "INVALID_SIGNED_PRODUCER_HANDOFF"
        if not 1 <= len(raw) <= MAX_WIRE_BYTES or not 1 <= len(policy_raw) <= MAX_POLICY_BYTES:
            return False, "PRODUCER_HANDOFF_LIMIT"
        if not hmac.compare_digest(hashlib.sha256(policy_raw).hexdigest(),
                                   expected_policy_sha256):
            return False, "PRODUCER_POLICY_PIN_DIVERGENCE"
        policy = json.loads(policy_raw.decode("utf-8"))
        if type(policy) is not dict or set(policy) != {
                "format", "producer_id", "registry_identity", "key_sha256", "revision", "state"}:
            return False, "INVALID_PRODUCER_POLICY"
        if policy["format"] != POLICY or policy_bytes(**{
                k: v for k, v in policy.items() if k != "format"}) != policy_raw:
            return False, "INVALID_PRODUCER_POLICY"
        if (policy["producer_id"] != expected_producer_id
                or policy["registry_identity"] != expected_registry_identity
                or not hmac.compare_digest(hashlib.sha256(public_key).hexdigest(),
                                           policy["key_sha256"])):
            return False, "PRODUCER_IDENTITY_DIVERGENCE"
        if policy["revision"] < minimum_policy_revision:
            return False, "PRODUCER_POLICY_ROLLBACK"
        if policy["state"] != "ACTIVE":
            return False, "PRODUCER_KEY_REVOKED"
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256):
            return False, "CUSTODY_HANDOFF_PIN_DIVERGENCE"
        signed = statement(producer_id=expected_producer_id,
            registry_identity=expected_registry_identity, package_sha256=expected_sha256,
            policy_sha256=expected_policy_sha256, sequence=expected_sequence,
            previous_sha256=expected_previous_sha256)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, DOMAIN + signed)
        # Bind the actual package identity, not merely its detached statement.
        private = _decode(raw)
        if private.get("identity") != expected_registry_identity:
            return False, "PRODUCER_PACKAGE_SCOPE_DIVERGENCE"
        result = verify_handoff(db=db, raw=raw, expected_sha256=expected_sha256)
        if result != (True, PRIOR_PASS):
            return result
        return True, PASS
    except ERRORS:
        return False, "INVALID_SIGNED_PRODUCER_HANDOFF"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "CUSTODY_SOURCE_REPLAY_RUNTIME_INVALID"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_SIGNED_PRODUCER_HANDOFF"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
