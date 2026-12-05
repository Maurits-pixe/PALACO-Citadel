"""RIO v7.4 independent timestamp and revocation evidence (draft-only).

Timestamp certificates prove existence no later than their signed UTC genTime.
They do not magically establish the true event time; strict policy requires a
certificate at or before the event's claimed effective/observation time.
The TSA and revocation authority must be independently trusted and pinned.
No issuance, merge or activation is authorized by this verifier.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import (
    GENESIS as SUCCESSION_GENESIS, _chain, _pub, _sig,
    inspect_succession_and_notary, SuccessionState,
)
from visitcard_v72_notary import GENESIS as NOTARY_GENESIS, _time
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

TSA_DOMAIN = b"PALACO-RIO-V74-TSA\x00"
REVOCATION_DOMAIN = b"PALACO-RIO-V74-REVOCATION\x00"
TSA_SCOPE = "RIO-VISITCARD-V7.4-TIMESTAMP"
REVOCATION_SCOPE = "RIO-VISITCARD-V7.4-REVOCATION"
MAX_EVIDENCE = 4096
MAX_CERTIFICATES = 8192


def _digest(obj: Any) -> str:
    return hashlib.sha256(_canonical(obj)).hexdigest()


def _signed(record: Any, *, public_key: bytes, signer_id: str,
            domain: bytes, fields: set[str], scope: str) -> dict:
    if not isinstance(record, dict) or set(record) != {"payload", "signature"}:
        raise ValueError("signed record shape")
    payload = record["payload"]
    if not isinstance(payload, dict) or set(payload) != fields:
        raise ValueError("signed payload shape")
    if payload["version"] != 1 or type(payload["version"]) is not int:
        raise ValueError("version")
    if payload["scope"] != scope or payload["signer_id"] != signer_id:
        raise ValueError("identity/scope")
    Ed25519PublicKey.from_public_bytes(public_key).verify(
        _sig(record["signature"]),
        domain + signer_id.encode("utf-8") + b"\x00" + _canonical(payload),
    )
    return payload


def verify_trusted_time_and_revocation(
    db: sqlite3.Connection, *,
    initial_keys: Mapping[str, bytes],
    initial_ids: tuple[str, str],
    governor_keys: Mapping[str, bytes],
    governor_ids: tuple[str, str],
    succession_sequence: int,
    succession_head_sha256: str,
    notary_sequence: int,
    notary_head_sha256: str,
    tsa_id: str,
    tsa_public_key: bytes,
    revocation_id: str,
    revocation_public_key: bytes,
    certificates: list[dict],
    revocation_snapshot: dict,
    independently_pinned_evidence_sha256: str,
) -> tuple[bool, str]:
    """Fail closed. External pin must be obtained independently of the payload.

    Exact certificates bind every successor event and notary evidence record.
    A TSA certificate must precede the event's claimed effective/observed time;
    a trusted revocation snapshot must show the TSA key and historical auditor
    keys unrevoked at certification. The snapshot itself needs external freshness.
    """
    try:
        if (not isinstance(db, sqlite3.Connection) or db.in_transaction
            or not isinstance(tsa_id, str) or not tsa_id
            or not isinstance(revocation_id, str) or not revocation_id
            or tsa_id == revocation_id
            or tsa_id in (*initial_ids, *governor_ids)
            or revocation_id in (*initial_ids, *governor_ids)
            or not isinstance(tsa_public_key, bytes) or len(tsa_public_key) != 32
            or not isinstance(revocation_public_key, bytes) or len(revocation_public_key) != 32
            or tsa_public_key == revocation_public_key
            or tsa_public_key in (*initial_keys.values(), *governor_keys.values())
            or revocation_public_key in (*initial_keys.values(), *governor_keys.values())
            or not _hex(independently_pinned_evidence_sha256)
            or not isinstance(certificates, list)
            or len(certificates) > MAX_CERTIFICATES
            or type(succession_sequence) is not int or type(notary_sequence) is not int):
            return False, "INVALID_TRUST_CONFIGURATION"
        # Verify the original cryptographic history before trusting timestamps.
        original = inspect_succession_and_notary(
            db, initial_keys=initial_keys, initial_ids=initial_ids,
            governor_keys=governor_keys, governor_ids=governor_ids,
            independently_pinned_sequence=succession_sequence,
            independently_pinned_head_sha256=succession_head_sha256,
            independently_pinned_notary_sequence=notary_sequence,
            independently_pinned_notary_head_sha256=notary_head_sha256)
        if original.state != SuccessionState.VERIFIED_INFORMATIONAL:
            return False, "V73_HISTORY_INVALID"

        if _digest({"certificates": certificates,
                    "revocation_snapshot": revocation_snapshot}) != independently_pinned_evidence_sha256:
            return False, "EVIDENCE_PIN_MISMATCH"

        rev = _signed(revocation_snapshot, public_key=revocation_public_key,
            signer_id=revocation_id, domain=REVOCATION_DOMAIN,
            scope=REVOCATION_SCOPE,
            fields={"version", "scope", "signer_id", "snapshot_at", "revoked"})
        snapshot_at = _time(rev["snapshot_at"])
        entries = rev["revoked"]
        if not isinstance(entries, list) or len(entries) > MAX_EVIDENCE:
            return False, "REVOCATION_LIST_INVALID"
        revoked = {}
        for item in entries:
            if not isinstance(item, dict) or set(item) != {"public_key", "revoked_at"}:
                return False, "REVOCATION_ITEM_INVALID"
            key = _pub(item["public_key"])
            effective = _time(item["revoked_at"])
            if key in revoked or effective > snapshot_at:
                return False, "REVOCATION_ITEM_INVALID"
            revoked[key] = effective
        # A trust snapshot is not fresh merely because it carries a timestamp:
        # freshness/availability of the independently pinned snapshot is external.
        db.execute("BEGIN")
        try:
            transitions = db.execute(
                "SELECT evidence_json FROM rio_v73_succession ORDER BY sequence").fetchall()
            notaries = db.execute(
                "SELECT evidence_json FROM rio_v72_notary ORDER BY sequence").fetchall()
        finally:
            db.rollback()
        if len(transitions) != succession_sequence or len(notaries) != notary_sequence:
            return False, "EVIDENCE_ROW_COUNT_MISMATCH"
        expected = {}
        roster = dict(initial_keys)
        ids = initial_ids
        all_keys = dict(initial_keys)
        # Each successor event is timestamped before its effective_at.
        for index, (raw,) in enumerate(transitions, 1):
            item = json.loads(raw)
            payload = item["payload"]
            ref = ("succession", index)
            expected[ref] = (_digest(item), _time(payload["effective_at"]),
                             tuple(roster.values()))
            roster = {name: _pub(payload["new_public_keys"][name])
                      for name in payload["new_auditors"]}
            ids = tuple(payload["new_auditors"])
            all_keys.update(roster)
        # Notary certificate attests the serialized evidence, not merely a bundle id.
        for index, (raw,) in enumerate(notaries, 1):
            item = json.loads(raw)
            stamp = _time(item["receipts"][0]["payload"]["observed_at"])
            keys_at_time = dict(initial_keys)
            for (transition_raw,) in transitions:
                event = json.loads(transition_raw)["payload"]
                if stamp >= _time(event["effective_at"]):
                    keys_at_time = {name: _pub(event["new_public_keys"][name])
                                    for name in event["new_auditors"]}
            expected[("notary", index)] = (_digest(item), stamp,
                                          tuple(keys_at_time.values()))

        if len(certificates) != len(expected):
            return False, "TIMESTAMP_COVERAGE_INVALID"
        seen = set()
        for cert in certificates:
            body = _signed(cert, public_key=tsa_public_key, signer_id=tsa_id,
                domain=TSA_DOMAIN, scope=TSA_SCOPE,
                fields={"version", "scope", "signer_id", "kind", "sequence",
                        "evidence_sha256", "gen_time"})
            ref = (body["kind"], body["sequence"])
            if (type(body["sequence"]) is not int or ref not in expected
                or ref in seen):
                return False, "TIMESTAMP_REFERENCE_INVALID"
            seen.add(ref)
            digest, event_at, keys = expected[ref]
            gen_time = _time(body["gen_time"])
            if (body["evidence_sha256"] != digest or gen_time > event_at
                or gen_time > snapshot_at):
                return False, "BACKDATED_OR_UNBOUND_TIMESTAMP"
            for key in (*keys, tsa_public_key):
                if key in revoked and revoked[key] <= gen_time:
                    return False, "REVOKED_KEY_AT_CERTIFICATION"
        return True, "VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError,
            sqlite3.Error, InvalidSignature, UnicodeError):
        if isinstance(db, sqlite3.Connection) and db.in_transaction:
            db.rollback()
        return False, "UNTRUSTED_OR_MALFORMED_EVIDENCE"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
