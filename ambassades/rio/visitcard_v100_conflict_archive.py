"""RIO v10.0 draft: signed conflict evidence and archive checkpoint witness.
Offline, read-only, no execution authority. Historical keys must be pinned
by the caller through an independent governance channel.
"""
from typing import Any
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v98_witness_gossip import _signed
from visitcard_v99_receipt_registry import (
    verify_gossip_receipt_registry, MAX_ITEMS, GENESIS, CONFLICT_FIELDS)
from visitcard_v74_trusted_time import _digest
from visitcard_v73_auditor_succession import _sig
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V100-ARCHIVE-CHECKPOINT\x00"
SCOPE = "RIO-VISITCARD-V10.0-ARCHIVE-CHECKPOINT"

def verify_conflict_archive(*, v99_parameters, alternate_observations,
                            archive_keys, attestations, previous_checkpoint_sha256,
                            pinned_checkpoint_sha256):
    """Return informational verification only; conflicts always deny."""
    try:
        ok, reason = verify_gossip_receipt_registry(**v99_parameters)
        if not ok and reason != "DURABLE_CONFLICT_QUARANTINE_HOLD":
            return False, "V99_" + reason
        ledger = v99_parameters["historical_conflict_ledger"]
        gossip_params = v99_parameters["v98_parameters"]
        gossip = gossip_params["independent_gossip_witnesses"]
        histories = gossip_params["witnessed_histories"]
        pub = gossip_params["v97_parameters"]["publication_witness_keys"]
        custody = gossip_params["v97_parameters"]["v96_parameters"]["custodian_public_keys"]
        receipt = v99_parameters["receipt_authorities"]
        reserved = [gossip, pub, custody, receipt]
        if (not isinstance(archive_keys, dict) or len(archive_keys) != 2
            or any(not isinstance(n, str) or not 1 <= len(n) <= 128
                   or not isinstance(k, bytes) or len(k) != 32
                   for n, k in archive_keys.items())
            or len(set(archive_keys.values())) != 2
            or any(set(archive_keys) & set(r) or
                   set(archive_keys.values()) & set(r.values()) for r in reserved)):
            return False, "ARCHIVE_INDEPENDENCE_INVALID"
        if (not isinstance(alternate_observations, list)
            or len(alternate_observations) != len(ledger)
            or len(ledger) > MAX_ITEMS):
            return False, "CONFLICT_EVIDENCE_COVERAGE_INVALID"
        for event, alternate in zip(ledger, alternate_observations):
            witness = event["gossip_witness_id"]
            canonical = histories[witness][event["observation_sequence"] - 1]
            p = _signed(canonical, witness=witness, key=gossip[witness])
            q = _signed(alternate, witness=witness, key=gossip[witness])
            if (p["sequence"] != q["sequence"] or
                event["canonical_sha256"] != _digest(canonical) or
                event["conflicting_sha256"] != _digest(alternate) or
                p == q):
                return False, "CONFLICT_EVIDENCE_BINDING_INVALID"
        for pin in (previous_checkpoint_sha256, pinned_checkpoint_sha256):
            if (not isinstance(pin, str) or len(pin) != 64
                or any(c not in "0123456789abcdef" for c in pin)):
                return False, "ARCHIVE_PIN_INVALID"
        payload = {"version": 1, "scope": SCOPE, "go13": "HOLD",
                   "previous_checkpoint_sha256": previous_checkpoint_sha256,
                   "ledger_sha256": _digest(ledger),
                   "evidence_sha256": _digest(alternate_observations),
                   "receipt_history_sha256": v99_parameters["independently_pinned_receipt_sha256"],
                   "archive_roster_sha256": _digest({n: k.hex() for n, k in archive_keys.items()}),
                   "count": len(ledger)}
        if _digest(payload) != pinned_checkpoint_sha256:
            return False, "ARCHIVE_CHECKPOINT_PIN_MISMATCH"
        if not isinstance(attestations, dict) or set(attestations) != set(archive_keys):
            return False, "ARCHIVE_QUORUM_INCOMPLETE"
        for identity, key in archive_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(attestations[identity]),
                DOMAIN + identity.encode() + b"\x00" + _canonical(payload))
        if ledger:
            return False, "AUTHENTIC_CONFLICT_ARCHIVE_QUARANTINED"
        return True, "VERIFIED_ARCHIVE_INFORMATIONAL_GO13_HOLD"
    except (ValueError, TypeError, KeyError, IndexError, AttributeError,
            OverflowError, InvalidSignature, RecursionError):
        return False, "INVALID_CONFLICT_ARCHIVE"

def execution_permitted(*args: Any, **kwargs: Any) -> bool:
    return False
