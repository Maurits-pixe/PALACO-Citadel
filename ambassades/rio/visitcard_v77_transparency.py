"""RIO v7.7 split-view-resistant dual-custodian transparency checkpoints.

This read-only verifier checks TWO independently signed, append-only
observation histories for the SAME v7.6 revocation checkpoint. It does not
publish checkpoints or prove global log availability. A separately entrusted
high-water pin is required. GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature

from visitcard_v74_trusted_time import _signed, _digest
from visitcard_v72_notary import _time
from visitcard_v76_revocation_custody import verify_revocation_custody
from visitcard_release_review import _hex

DOMAIN = b"PALACO-RIO-V77-TRANSPARENCY-CHECKPOINT\x00"
SCOPE = "RIO-VISITCARD-V7.7-TRANSPARENCY"
GENESIS = hashlib.sha256(b"PALACO-RIO-V77-TRANSPARENCY-GENESIS").hexdigest()
MAX_EPOCHS = 4096
MAX_AGE_SECONDS = 300
MAX_FUTURE_SKEW_SECONDS = 60
FIELDS = {
    "version", "scope", "signer_id", "epoch",
    "previous_checkpoint_sha256", "revocation_sequence",
    "revocation_head_sha256", "snapshot_sha256",
    "observed_at", "go13",
}


def verify_transparency_consistency(
    *, v76_parameters: Mapping[str, Any],
    checkpoint_histories: Mapping[str, list[dict]],
    independently_pinned_epoch: int,
    independently_pinned_terminal_heads: Mapping[str, str],
    independently_pinned_histories_sha256: str,
) -> tuple[bool, str]:
    """Deny split views, truncation, replay, signer spoofing and pin mismatch.

    Both custodians publish one checkpoint per epoch. Every checkpoint
    binds the SAME independently verified v7.6 revocation terminal state.
    Separate predecessor chains and externally pinned terminal heads ensure
    local continuity, while pairwise equality prevents inconsistent views
    across the two evidence histories included in this verification.
    """
    try:
        if (not isinstance(v76_parameters, Mapping)
            or not isinstance(checkpoint_histories, Mapping)
            or not isinstance(independently_pinned_terminal_heads, Mapping)
            or type(independently_pinned_epoch) is not int
            or not 1 <= independently_pinned_epoch <= MAX_EPOCHS
            or not _hex(independently_pinned_histories_sha256)):
            return False, "INVALID_TRANSPARENCY_CONFIGURATION"
        custodians = v76_parameters.get("independent_custodians")
        if (not isinstance(custodians, Mapping)
            or len(custodians) != 2
            or set(checkpoint_histories) != set(custodians)
            or set(independently_pinned_terminal_heads) != set(custodians)):
            return False, "INDEPENDENT_CUSTODY_ROSTER_MISMATCH"
        if any(not _hex(head) for head in independently_pinned_terminal_heads.values()):
            return False, "INVALID_TERMINAL_HEAD_PIN"

        passed, reason = verify_revocation_custody(**v76_parameters)
        if not passed:
            return False, "V76_" + reason

        sequence = v76_parameters["independently_pinned_sequence"]
        head = v76_parameters["independently_pinned_head_sha256"]
        parameters = v76_parameters["v75_parameters"]
        snapshot = parameters["revocation_snapshot"]
        snapshot_sha = _digest(snapshot)
        snapshot_time = _time(snapshot["payload"]["snapshot_at"])
        trusted_now = parameters["trusted_now"]
        if not isinstance(trusted_now, datetime) or trusted_now.tzinfo is None:
            return False, "INVALID_TRUSTED_CLOCK"

        if _digest(dict(checkpoint_histories)) != independently_pinned_histories_sha256:
            return False, "HISTORIES_EXTERNAL_PIN_MISMATCH"
        # Require a full independently signed history from EACH custodian.
        epoch_pairs = {}
        for signer, public_key in custodians.items():
            history = checkpoint_histories[signer]
            if (not isinstance(history, list)
                or len(history) != independently_pinned_epoch):
                return False, "TRANSPARENCY_HISTORY_TRUNCATED"
            prior = GENESIS
            previous_time = None
            for number, item in enumerate(history, 1):
                payload = _signed(
                    item, public_key=public_key, signer_id=signer,
                    domain=DOMAIN, scope=SCOPE, fields=FIELDS)
                if (type(payload["epoch"]) is not int
                    or type(payload["revocation_sequence"]) is not int
                    or payload["epoch"] != number
                    or payload["previous_checkpoint_sha256"] != prior
                    or payload["revocation_sequence"] != sequence
                    or payload["revocation_head_sha256"] != head
                    or payload["snapshot_sha256"] != snapshot_sha
                    or payload["go13"] != "HOLD"):
                    return False, "CHECKPOINT_CHAIN_OR_BOUND_STATE_INVALID"
                observed = _time(payload["observed_at"])
                if (observed < snapshot_time
                    or previous_time is not None and observed < previous_time
                    or (trusted_now - observed).total_seconds() > MAX_AGE_SECONDS
                    or (observed - trusted_now).total_seconds() >
                       MAX_FUTURE_SKEW_SECONDS):
                    return False, "CHECKPOINT_CLOCK_OR_ORDER_INVALID"
                previous_time = observed
                epoch_pairs.setdefault(number, []).append((
                    payload["revocation_sequence"],
                    payload["revocation_head_sha256"],
                    payload["snapshot_sha256"],
                ))
                prior = _digest({
                    "version": 1, "epoch": number,
                    "previous_checkpoint_sha256": prior,
                    "signed_evidence_sha256": _digest(item),
                    "go13": "HOLD",
                })
            if prior != independently_pinned_terminal_heads[signer]:
                return False, "TERMINAL_CHECKPOINT_ROLLBACK_OR_SPLIT_VIEW"
        if (len(epoch_pairs) != independently_pinned_epoch
            or any(len(pair) != 2 or pair[0] != pair[1]
                   for pair in epoch_pairs.values())):
            return False, "CROSS_CUSTODIAN_SPLIT_VIEW"
        return True, "VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (ValueError, KeyError, TypeError, AttributeError,
            OverflowError, InvalidSignature):
        return False, "UNTRUSTED_OR_MALFORMED_TRANSPARENCY_EVIDENCE"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
