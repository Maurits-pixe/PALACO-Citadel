"""RIO v7.5 two-source timestamp and witness freshness verification.

This verifier is informational: caller must independently obtain trust roots,
trusted current time and an out-of-band pinned digest; a signed statement
alone does not prove that a witness was independent or its clock truthful.
GO-13 remains DRAFT/HOLD/DENY.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

from visitcard_v74_trusted_time import (
    _signed, _digest, TSA_DOMAIN, TSA_SCOPE,
    REVOCATION_DOMAIN, REVOCATION_SCOPE,
    verify_trusted_time_and_revocation,
)
from visitcard_v73_auditor_succession import _sig, _pub
from visitcard_v72_notary import _time
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

FRESHNESS_DOMAIN = b"PALACO-RIO-V75-FRESHNESS\x00"
FRESHNESS_SCOPE = "RIO-VISITCARD-V7.5-INDEPENDENT-FRESHNESS"
MAX_AGE_SECONDS = 300
MAX_CLOCK_SKEW_SECONDS = 60
MAX_TIMESTAMP_DIVERGENCE_SECONDS = 300
MAX_CERTIFICATES = 8192


def verify_fresh_dual_source(
    db: Any, *,
    initial_keys: Mapping[str, bytes],
    initial_ids: tuple[str, str],
    governor_keys: Mapping[str, bytes],
    governor_ids: tuple[str, str],
    succession_sequence: int,
    succession_head_sha256: str,
    notary_sequence: int,
    notary_head_sha256: str,
    primary_tsa_id: str,
    primary_tsa_public_key: bytes,
    secondary_tsa_id: str,
    secondary_tsa_public_key: bytes,
    revocation_id: str,
    revocation_public_key: bytes,
    primary_certificates: list[dict],
    secondary_certificates: list[dict],
    revocation_snapshot: dict,
    witnesses: Mapping[str, bytes],
    freshness_attestations: list[dict],
    trusted_now: datetime,
    independently_pinned_v74_sha256: str,
    independently_pinned_v75_sha256: str,
) -> tuple[bool, str]:
    """Fail closed for stale, split-view, improperly separated or unbound proof.

    The caller must guarantee trusted_now is obtained from a trusted source
    independent of ALL signers, and pinned evidence digests from durable custody.
    """
    try:
        if (not isinstance(trusted_now, datetime)
            or trusted_now.tzinfo is None or trusted_now.utcoffset() is None
            or not isinstance(witnesses, Mapping) or len(witnesses) != 2
            or not isinstance(freshness_attestations, list)
            or len(freshness_attestations) != 2
            or not isinstance(secondary_certificates, list)
            or len(secondary_certificates) > MAX_CERTIFICATES
            or not _hex(independently_pinned_v75_sha256)):
            return False, "INVALID_FRESHNESS_CONFIGURATION"
        names = [*initial_ids, *governor_ids,
                 primary_tsa_id, secondary_tsa_id, revocation_id,
                 *witnesses.keys()]
        keys = [*initial_keys.values(), *governor_keys.values(),
                primary_tsa_public_key, secondary_tsa_public_key,
                revocation_public_key, *witnesses.values()]
        if (len(names) != len(set(names)) or len(keys) != len(set(keys))
            or any(not isinstance(n, str) or not n or len(n) > 128 for n in names)
            or any(not isinstance(k, bytes) or len(k) != 32 for k in keys)):
            return False, "TRUST_ROOTS_NOT_INDEPENDENT"

        v74_ok, v74_reason = verify_trusted_time_and_revocation(
            db, initial_keys=initial_keys, initial_ids=initial_ids,
            governor_keys=governor_keys, governor_ids=governor_ids,
            succession_sequence=succession_sequence,
            succession_head_sha256=succession_head_sha256,
            notary_sequence=notary_sequence,
            notary_head_sha256=notary_head_sha256,
            tsa_id=primary_tsa_id, tsa_public_key=primary_tsa_public_key,
            revocation_id=revocation_id,
            revocation_public_key=revocation_public_key,
            certificates=primary_certificates,
            revocation_snapshot=revocation_snapshot,
            independently_pinned_evidence_sha256=independently_pinned_v74_sha256,
        )
        if not v74_ok:
            return False, "PRIMARY_" + v74_reason

        evidence = {
            "primary_certificates": primary_certificates,
            "secondary_certificates": secondary_certificates,
            "revocation_snapshot": revocation_snapshot,
            "freshness_attestations": freshness_attestations,
            "succession_sequence": succession_sequence,
            "succession_head_sha256": succession_head_sha256,
            "notary_sequence": notary_sequence,
            "notary_head_sha256": notary_head_sha256,
        }
        if _digest(evidence) != independently_pinned_v75_sha256:
            return False, "V75_EVIDENCE_PIN_MISMATCH"

        rev_payload = _signed(revocation_snapshot,
            public_key=revocation_public_key, signer_id=revocation_id,
            domain=REVOCATION_DOMAIN, scope=REVOCATION_SCOPE,
            fields={"version", "scope", "signer_id", "snapshot_at", "revoked"})
        snapshot_at = _time(rev_payload["snapshot_at"])
        now = trusted_now.astimezone(snapshot_at.tzinfo)
        age = (now - snapshot_at).total_seconds()
        if not -MAX_CLOCK_SKEW_SECONDS <= age <= MAX_AGE_SECONDS:
            return False, "REVOCATION_SNAPSHOT_STALE_OR_FUTURE"

        # Apply the same signed revocation snapshot to newly introduced roots.
        revoked = {}
        for item in rev_payload["revoked"]:
            if (not isinstance(item, dict)
                or set(item) != {"public_key", "revoked_at"}):
                return False, "REVOCATION_ITEM_INVALID"
            key = _pub(item["public_key"])
            effective = _time(item["revoked_at"])
            if key in revoked or effective > snapshot_at:
                return False, "REVOCATION_ITEM_INVALID"
            revoked[key] = effective

        # Primary and secondary must cover the identical set of signed
        # records with distinct independent signing identities and bounded
        # timestamp divergence.
        def collect(records: list[dict], key: bytes, signer: str) -> dict:
            indexed = {}
            for record in records:
                p = _signed(record, public_key=key, signer_id=signer,
                    domain=TSA_DOMAIN, scope=TSA_SCOPE,
                    fields={"version", "scope", "signer_id", "kind",
                            "sequence", "evidence_sha256", "gen_time"})
                index = (p["kind"], p["sequence"])
                if (type(p["sequence"]) is not int or p["sequence"] < 1
                    or p["kind"] not in ("succession", "notary")
                    or not _hex(p["evidence_sha256"]) or index in indexed):
                    raise ValueError("duplicate or invalid TSA reference")
                indexed[index] = p
            return indexed

        primary = collect(primary_certificates, primary_tsa_public_key,
                          primary_tsa_id)
        secondary = collect(secondary_certificates, secondary_tsa_public_key,
                            secondary_tsa_id)
        if set(primary) != set(secondary):
            return False, "SPLIT_TIMESTAMP_COVERAGE"
        for index, a in primary.items():
            b = secondary[index]
            a_time = _time(a["gen_time"])
            b_time = _time(b["gen_time"])
            if (a["evidence_sha256"] != b["evidence_sha256"]
                or abs((a_time-b_time).total_seconds()) > MAX_TIMESTAMP_DIVERGENCE_SECONDS
                or a_time > snapshot_at or b_time > snapshot_at
                or (secondary_tsa_public_key in revoked and
                    revoked[secondary_tsa_public_key] <= b_time)):
                return False, "TIMESTAMP_SOURCES_DIVERGE"
            # Secondary timestamps must also precede the claimed event time.
            # Primary v7.4 already verified that claim for the same digest.
            if b_time > a_time:
                return False, "SECONDARY_TIMESTAMP_TOO_LATE"

        # Freshness attestations bind BOTH sets of timestamp evidence and
        # checkpoint heads; witness times must fall in the allowed window.
        subject = _digest({
            "primary_certificates": primary_certificates,
            "secondary_certificates": secondary_certificates,
            "revocation_snapshot": revocation_snapshot,
            "succession_sequence": succession_sequence,
            "succession_head_sha256": succession_head_sha256,
            "notary_sequence": notary_sequence,
            "notary_head_sha256": notary_head_sha256,
        })
        seen = set()
        for item in freshness_attestations:
            if not isinstance(item, dict) or not isinstance(item.get("payload"), dict):
                return False, "FRESHNESS_ATTESTATION_INVALID"
            signer = item["payload"].get("signer_id")
            if signer not in witnesses or signer in seen:
                return False, "WITNESS_DUPLICATE_OR_UNKNOWN"
            p = _signed(item, public_key=witnesses[signer],
                signer_id=signer, domain=FRESHNESS_DOMAIN, scope=FRESHNESS_SCOPE,
                fields={"version", "scope", "signer_id", "subject_sha256",
                        "witnessed_at"})
            seen.add(signer)
            issued_at = _time(p["witnessed_at"])
            elapsed = (now - issued_at).total_seconds()
            if (p["subject_sha256"] != subject
                or not -MAX_CLOCK_SKEW_SECONDS <= elapsed <= MAX_AGE_SECONDS
                or issued_at < snapshot_at
                or (witnesses[signer] in revoked and
                    revoked[witnesses[signer]] <= issued_at)):
                return False, "WITNESS_STALE_OR_EVIDENCE_DIVERGENCE"
        return True, "VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, InvalidSignature):
        return False, "UNTRUSTED_OR_MALFORMED_FRESHNESS_EVIDENCE"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
