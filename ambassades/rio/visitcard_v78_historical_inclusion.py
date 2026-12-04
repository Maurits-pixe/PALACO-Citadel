"""RIO v7.8 historical inclusion and cross-epoch prefix consistency.

Deterministic, domain-separated SHA-256 prefix commitment; this is a full
replay proof, NOT a logarithmic Merkle inclusion proof. Both custodians sign
independent per-epoch historical prefixes. Outside pins and clock remain
mandatory. GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature

from visitcard_v74_trusted_time import _signed, _digest
from visitcard_v72_notary import _time
from visitcard_v77_transparency import verify_transparency_consistency
from visitcard_release_review import _hex

DOMAIN = b"PALACO-RIO-V78-HISTORICAL-PREFIX\x00"
SCOPE = "RIO-VISITCARD-V7.8-HISTORICAL-PREFIX"
GENESIS = hashlib.sha256(b"PALACO-RIO-V78-PREFIX-GENESIS").hexdigest()
CHECKPOINT_GENESIS = hashlib.sha256(
    b"PALACO-RIO-V78-CHECKPOINT-GENESIS").hexdigest()
MAX_EPOCHS = 4096
MAX_EVENTS = 4096
FIELDS = {
    "version", "scope", "signer_id", "epoch", "event_count",
    "event_prefix_sha256", "previous_checkpoint_sha256",
    "observed_at", "go13",
}


def event_prefixes(events: list[dict]) -> list[str]:
    """Full replay of a canonical event list; index zero is genesis."""
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise ValueError("invalid event list")
    result = [GENESIS]
    for index, event in enumerate(events, 1):
        if not isinstance(event, dict):
            raise ValueError("invalid event")
        result.append(_digest({
            "version": 1, "index": index,
            "previous_sha256": result[-1],
            "event_sha256": _digest(event),
            "go13": "HOLD",
        }))
    return result


def verify_historical_inclusion(
    *, v77_parameters: Mapping[str, Any],
    historical_checkpoints: Mapping[str, list[dict]],
    inclusion_proofs: list[dict],
    independently_pinned_epoch: int,
    independently_pinned_heads: Mapping[str, str],
    independently_pinned_bundle_sha256: str,
) -> tuple[bool, str]:
    """Fail closed on omitted events, altered prefixes or forked epoch states."""
    try:
        if (not isinstance(v77_parameters, Mapping)
            or not isinstance(historical_checkpoints, Mapping)
            or not isinstance(independently_pinned_heads, Mapping)
            or not isinstance(inclusion_proofs, list)
            or type(independently_pinned_epoch) is not int
            or not 1 <= independently_pinned_epoch <= MAX_EPOCHS
            or not _hex(independently_pinned_bundle_sha256)):
            return False, "INVALID_HISTORICAL_CONFIGURATION"

        ok, reason = verify_transparency_consistency(**v77_parameters)
        if not ok:
            return False, "V77_" + reason
        v76 = v77_parameters["v76_parameters"]
        events = v76["revocation_events"]
        prefixes = event_prefixes(events)
        if (type(v76["independently_pinned_sequence"]) is not int
            or v76["independently_pinned_sequence"] != len(events)):
            return False, "REVOCATION_HIGH_WATER_INVALID"
        custodians = v76["independent_custodians"]
        if (set(historical_checkpoints) != set(custodians)
            or set(independently_pinned_heads) != set(custodians)
            or any(not _hex(h) for h in independently_pinned_heads.values())):
            return False, "HISTORICAL_CUSTODIAN_ROSTER_MISMATCH"
        if (_digest({"historical_checkpoints": dict(historical_checkpoints),
                     "inclusion_proofs": inclusion_proofs})
            != independently_pinned_bundle_sha256):
            return False, "INDEPENDENT_HISTORICAL_BUNDLE_PIN_MISMATCH"

        trusted_now = v76["v75_parameters"]["trusted_now"]
        if not isinstance(trusted_now, datetime) or trusted_now.tzinfo is None:
            return False, "INVALID_TRUSTED_CLOCK"
        epoch_values = {}
        for signer, public_key in custodians.items():
            checkpoints = historical_checkpoints[signer]
            if (not isinstance(checkpoints, list)
                or len(checkpoints) != independently_pinned_epoch):
                return False, "HISTORICAL_EPOCH_TRUNCATION"
            previous = CHECKPOINT_GENESIS
            previous_time = None
            previous_count = 0
            for epoch, checkpoint in enumerate(checkpoints, 1):
                payload = _signed(
                    checkpoint, public_key=public_key, signer_id=signer,
                    domain=DOMAIN, scope=SCOPE, fields=FIELDS)
                count = payload["event_count"]
                observed = _time(payload["observed_at"])
                if (type(payload["epoch"]) is not int or
                    payload["epoch"] != epoch or
                    type(count) is not int or
                    not previous_count <= count <= len(events) or
                    payload["event_prefix_sha256"] != prefixes[count] or
                    payload["previous_checkpoint_sha256"] != previous or
                    payload["go13"] != "HOLD" or
                    (previous_time is not None and observed < previous_time) or
                    (observed - trusted_now).total_seconds() > 60):
                    return False, "HISTORICAL_PREFIX_OR_ORDER_INVALID"
                if epoch == independently_pinned_epoch:
                    if (count != len(events)
                        or (trusted_now - observed).total_seconds() > 300):
                        return False, "HISTORICAL_FINAL_CHECKPOINT_STALE"
                epoch_values.setdefault(epoch, []).append((
                    count, payload["event_prefix_sha256"]))
                previous = _digest({
                    "version": 1, "epoch": epoch,
                    "previous_checkpoint_sha256": previous,
                    "signed_evidence_sha256": _digest(checkpoint),
                    "go13": "HOLD",
                })
                previous_count, previous_time = count, observed
            if previous != independently_pinned_heads[signer]:
                return False, "HISTORICAL_TERMINAL_HEAD_MISMATCH"
        if any(len(pair) != 2 or pair[0] != pair[1]
               for pair in epoch_values.values()):
            return False, "HISTORICAL_SPLIT_VIEW"

        # Each event must appear in an independently pinned historical
        # prefix. All cryptographic event bytes are checked by v7.6 above.
        expected = set(range(1, len(events) + 1))
        covered = set()
        for proof in inclusion_proofs:
            if not isinstance(proof, dict) or set(proof) != {
                "event_index", "epoch", "event_sha256", "prefix_sha256"}:
                return False, "INVALID_INCLUSION_PROOF"
            index, epoch = proof["event_index"], proof["epoch"]
            if (type(index) is not int or type(epoch) is not int
                or index not in expected or epoch not in epoch_values
                or index in covered):
                return False, "DUPLICATE_OR_UNKNOWN_EVENT_PROOF"
            count, committed = epoch_values[epoch][0]
            if (index > count or
                proof["event_sha256"] != _digest(events[index - 1]) or
                proof["prefix_sha256"] != committed):
                return False, "EVENT_INCLUSION_UNBOUND"
            covered.add(index)
        if covered != expected:
            return False, "HISTORICAL_EVENT_COVERAGE_INCOMPLETE"
        return True, "VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (ValueError, KeyError, TypeError, AttributeError,
            OverflowError, InvalidSignature):
        return False, "INVALID_HISTORICAL_INCLUSION_EVIDENCE"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
