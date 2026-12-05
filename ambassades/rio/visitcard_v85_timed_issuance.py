"""RIO v8.5 independently issued time-bound retention challenges.

Verifier only: signed issuance must originate from a disjoint pinned issuer;
two separate recipients bind their signed v8.4 responses to that issuance
and an externally supplied trusted clock. Self-reported timestamps alone
DO NOT prove response causality or real-world possession.
GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v72_notary import _time
from visitcard_v74_trusted_time import _digest
from visitcard_v84_retention_challenge import inspect_challenge_register
from visitcard_v83_retention import inspect_retention_registry
from visitcard_v82_snapshot_readback import verify_dual_recipient_readback
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

ISSUER_DOMAIN = b"PALACO-RIO-V85-ISSUED-CHALLENGE\x00"
RESPONSE_DOMAIN = b"PALACO-RIO-V85-TIMED-RESPONSE\x00"
ISSUER_SCOPE = "RIO-VISITCARD-V8.5-ISSUED-CHALLENGE"
RESPONSE_SCOPE = "RIO-VISITCARD-V8.5-TIMED-RESPONSE"
MAX_WINDOW_SECONDS = 300
MAX_CLOCK_SKEW_SECONDS = 30
MAX_EVIDENCE_BYTES = 16384
ISSUER_FIELDS = {
    "version", "scope", "issuer_id", "challenge_sha256",
    "challenge_nonce", "issued_at", "expires_at", "go13",
}
RESPONSE_FIELDS = {
    "version", "scope", "signer_id", "challenge_nonce",
    "challenge_sha256", "issuance_sha256", "response_sha256",
    "observed_at", "go13",
}


def _verify_signed(
    item: Any, *, public_key: bytes, signer_id: str,
    domain: bytes, fields: set[str], scope: str,
) -> dict:
    if (not isinstance(item, dict) or set(item) != {"payload", "signature"}
        or not isinstance(item["payload"],dict)
        or set(item["payload"]) != fields
        or not isinstance(public_key,bytes) or len(public_key) != 32
        or not isinstance(signer_id,str) or not signer_id
        or len(signer_id) > 128
        or len(_canonical(item)) > MAX_EVIDENCE_BYTES):
        raise ValueError("invalid signed envelope")
    payload=item["payload"]
    if (type(payload["version"]) is not int or payload["version"] != 1
        or payload["scope"] != scope or payload["go13"] != "HOLD"):
        raise ValueError("invalid signed payload")
    Ed25519PublicKey.from_public_bytes(public_key).verify(
        _sig(item["signature"]),
        domain + signer_id.encode() + b"\x00" + _canonical(payload))
    return payload


def verify_timed_retention_challenge(*,
    v82_parameters: Mapping[str,Any],
    retention_db: sqlite3.Connection,
    pinned_retention_sequence: int,
    pinned_retention_head_sha256: str,
    challenge_db: sqlite3.Connection,
    pinned_challenge_sequence: int,
    pinned_challenge_head_sha256: str,
    challenge_evidence: Mapping[str,Any],
    issued_challenge: Mapping[str,Any],
    issuer_id: str,
    issuer_public_key: bytes,
    timed_responses: list[dict],
    trusted_now: datetime,
    independently_pinned_v85_sha256: str,
) -> tuple[bool,str]:
    """Bind the challenged bytes to signed issuance and witnessed deadlines."""
    try:
        if (not isinstance(v82_parameters,Mapping)
            or not isinstance(retention_db,sqlite3.Connection)
            or not isinstance(challenge_db,sqlite3.Connection)
            or retention_db.in_transaction or challenge_db.in_transaction
            or not isinstance(challenge_evidence,dict)
            or not isinstance(timed_responses,list)
            or len(timed_responses) != 2
            or not isinstance(trusted_now,datetime)
            or trusted_now.tzinfo is None
            or type(pinned_challenge_sequence) is not int
            or pinned_challenge_sequence < 1
            or type(pinned_retention_sequence) is not int
            or pinned_retention_sequence < 1
            or not _hex(pinned_challenge_head_sha256)
            or not _hex(pinned_retention_head_sha256)
            or not _hex(independently_pinned_v85_sha256)):
            return False, "INVALID_V85_CONFIGURATION"
        recipients=v82_parameters["recipient_keys"]
        sender_keys=v82_parameters["sender_keys"]
        if (not isinstance(recipients,Mapping)
            or not isinstance(sender_keys,Mapping)
            or len(recipients) != 2
            or not isinstance(issuer_public_key,bytes)
            or len(issuer_public_key) != 32
            or issuer_public_key in recipients.values()
            or issuer_public_key in sender_keys.values()
            or issuer_id in recipients
            or issuer_id in sender_keys):
            return False, "INDEPENDENT_ISSUER_ROOT_REQUIRED"

        ok, reason=verify_dual_recipient_readback(**v82_parameters)
        if not ok:
            return False, "V82_"+reason
        retained=inspect_retention_registry(
            retention_db,recipient_keys=recipients,
            pinned_sequence=pinned_retention_sequence,
            pinned_head_sha256=pinned_retention_head_sha256)
        if retained != (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"):
            return False, "RETENTION_HISTORY_NOT_VERIFIED"
        inspected=inspect_challenge_register(
            challenge_db,recipient_keys=recipients,
            frozen_snapshot=v82_parameters["frozen_snapshot"],
            pinned_sequence=pinned_challenge_sequence,
            pinned_head_sha256=pinned_challenge_head_sha256)
        if inspected != (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"):
            return False, "CHALLENGE_HISTORY_NOT_VERIFIED"

        ch=challenge_evidence["challenge"]
        if (not isinstance(ch,dict)
            or not isinstance(ch.get("nonce"),str)):
            return False, "INVALID_CHALLENGE_SUBJECT"
        nonce=ch["nonce"]
        challenge_db.execute("BEGIN")
        try:
            row=challenge_db.execute(
                "SELECT evidence_json FROM rio_v84_challenges "
                "WHERE challenge_nonce=?", (nonce,)).fetchone()
            if row is None or row[0].encode() != _canonical(challenge_evidence):
                return False, "CHALLENGE_NOT_REGISTERED_AS_SIGNED"
        finally:
            challenge_db.rollback()

        issuance=_verify_signed(
            issued_challenge,public_key=issuer_public_key,
            signer_id=issuer_id,domain=ISSUER_DOMAIN,
            scope=ISSUER_SCOPE,fields=ISSUER_FIELDS)
        if (issuance["issuer_id"] != issuer_id
            or issuance["challenge_nonce"] != nonce
            or issuance["challenge_sha256"] != _digest(challenge_evidence)):
            return False, "ISSUANCE_BINDING_MISMATCH"
        start,end=_time(issuance["issued_at"]),_time(issuance["expires_at"])
        if (not start < end
            or (end-start).total_seconds() > MAX_WINDOW_SECONDS
            or (start-trusted_now).total_seconds() > MAX_CLOCK_SKEW_SECONDS
            or (trusted_now-end).total_seconds() > MAX_CLOCK_SKEW_SECONDS):
            return False, "ISSUANCE_EXPIRED_OR_INVALID"

        if (_digest({
            "issued_challenge":issued_challenge,
            "timed_responses":timed_responses,
            "challenge_sha256":_digest(challenge_evidence),
            "go13":"HOLD",
        }) != independently_pinned_v85_sha256):
            return False, "INDEPENDENT_V85_EVIDENCE_PIN_MISMATCH"
        expected={p["payload"]["recipient_id"]:p
                  for p in challenge_evidence["responses"]}
        if len(expected) != 2 or set(expected) != set(recipients):
            return False, "CHALLENGE_RECIPIENT_ROSTER_MISMATCH"
        seen=set()
        for signed in timed_responses:
            if not isinstance(signed,dict) or not isinstance(
                signed.get("payload"),dict):
                return False, "INVALID_TIMED_RESPONSE"
            signer=signed["payload"].get("signer_id")
            if signer not in recipients or signer in seen:
                return False, "DUPLICATE_OR_UNKNOWN_TIMED_RECIPIENT"
            p=_verify_signed(signed,public_key=recipients[signer],
                             signer_id=signer,domain=RESPONSE_DOMAIN,
                             scope=RESPONSE_SCOPE,fields=RESPONSE_FIELDS)
            observed=_time(p["observed_at"])
            if (p["signer_id"] != signer
                or p["challenge_nonce"] != nonce
                or p["challenge_sha256"] != _digest(challenge_evidence)
                or p["issuance_sha256"] != _digest(issued_challenge)
                or p["response_sha256"] != _digest(expected[signer])
                or observed < start or observed > end
                or (observed-trusted_now).total_seconds() >
                    MAX_CLOCK_SKEW_SECONDS):
                return False, "TIMED_RESPONSE_BINDING_OR_WINDOW_INVALID"
            seen.add(signer)
        if seen != set(recipients):
            return False, "TIMED_RESPONSE_QUORUM_INCOMPLETE"
        return True,"VERIFIED_TIMED_INFORMATIONAL_GO13_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError,InvalidSignature):
        if isinstance(challenge_db,sqlite3.Connection) and challenge_db.in_transaction:
            challenge_db.rollback()
        return False,"UNTRUSTED_OR_INVALID_TIMED_CHALLENGE"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
