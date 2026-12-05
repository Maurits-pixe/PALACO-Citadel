"""RIO v7.9 independent historical state roots and fork accountability.

Read-only, fail-closed review. Two separate externally pinned observers sign
the same hash of BOTH custodian checkpoints for each historical epoch.
Equivocation evidence must contain two *valid* conflicting signatures by the
same custodian, for the same epoch and predecessor. Such proof is BLOCKED,
not an authorization or an automatic revocation decision.

External witness independence, witness custody and high-water freshness are
operational prerequisites. GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import hashlib
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature

from visitcard_v74_trusted_time import _signed, _digest
from visitcard_v72_notary import _time
from visitcard_v78_historical_inclusion import (
    verify_historical_inclusion, DOMAIN as V78_DOMAIN,
    SCOPE as V78_SCOPE, FIELDS as V78_FIELDS,
)
from visitcard_release_review import _hex

ROOT_DOMAIN = b"PALACO-RIO-V79-INDEPENDENT-HISTORICAL-ROOT\x00"
ROOT_SCOPE = "RIO-VISITCARD-V7.9-HISTORICAL-ROOT"
ROOT_GENESIS = hashlib.sha256(
    b"PALACO-RIO-V79-HISTORICAL-ROOT-GENESIS").hexdigest()
ROOT_FIELDS = {
    "version", "scope", "signer_id", "epoch", "previous_root_sha256",
    "custodian_checkpoint_sha256", "event_count", "event_prefix_sha256",
    "observed_at", "go13",
}
MAX_EPOCHS = 4096


def verify_historical_roots_and_forks(
    *,
    v78_parameters: Mapping[str, Any],
    independent_observers: Mapping[str, bytes],
    root_attestations: list[dict],
    equivocation_proofs: list[dict],
    independently_pinned_epoch: int,
    independently_pinned_root_sha256: str,
    independently_pinned_evidence_sha256: str,
) -> tuple[bool, str]:
    """Verify all epochs, two observers per root, and signed fork exhibits."""
    try:
        if (not isinstance(v78_parameters, Mapping)
            or not isinstance(independent_observers, Mapping)
            or len(independent_observers) != 2
            or not isinstance(root_attestations, list)
            or not isinstance(equivocation_proofs, list)
            or type(independently_pinned_epoch) is not int
            or not 1 <= independently_pinned_epoch <= MAX_EPOCHS
            or len(root_attestations) != 2 * independently_pinned_epoch
            or len(equivocation_proofs) > MAX_EPOCHS
            or not _hex(independently_pinned_root_sha256)
            or not _hex(independently_pinned_evidence_sha256)):
            return False, "INVALID_ROOT_CONFIGURATION"

        v77 = v78_parameters["v77_parameters"]
        v76 = v77["v76_parameters"]
        old = v76["v75_parameters"]
        custodians = v76["independent_custodians"]
        names = [
            *old["initial_ids"], *old["governor_ids"],
            old["primary_tsa_id"], old["secondary_tsa_id"],
            old["revocation_id"], *old["witnesses"],
            *custodians, *independent_observers,
        ]
        keys = [
            *old["initial_keys"].values(), *old["governor_keys"].values(),
            old["primary_tsa_public_key"], old["secondary_tsa_public_key"],
            old["revocation_public_key"], *old["witnesses"].values(),
            *custodians.values(), *independent_observers.values(),
        ]
        if (len(set(names)) != len(names)
            or len(set(keys)) != len(keys)
            or any(not isinstance(n, str) or not n or len(n) > 128
                   for n in names)
            or any(not isinstance(k, bytes) or len(k) != 32 for k in keys)):
            return False, "OBSERVER_TRUST_ROOT_REUSE"
        if independently_pinned_epoch != v78_parameters[
            "independently_pinned_epoch"]:
            return False, "HISTORICAL_EPOCH_PIN_MISMATCH"

        passed, reason = verify_historical_inclusion(**v78_parameters)
        if not passed:
            return False, "V78_" + reason

        evidence = {
            "root_attestations": root_attestations,
            "equivocation_proofs": equivocation_proofs,
        }
        if _digest(evidence) != independently_pinned_evidence_sha256:
            return False, "INDEPENDENT_ROOT_EVIDENCE_PIN_MISMATCH"

        histories = v78_parameters["historical_checkpoints"]
        ordered_signers = sorted(custodians)
        now = old["trusted_now"]
        previous = ROOT_GENESIS
        found = set()
        for epoch in range(1, independently_pinned_epoch + 1):
            pair = [histories[signer][epoch - 1] for signer in ordered_signers]
            payload = pair[0]["payload"]
            count = payload["event_count"]
            prefix = payload["event_prefix_sha256"]
            combined = _digest({
                "version": 1, "epoch": epoch,
                "custodians": [
                    {"signer_id": signer, "checkpoint_sha256": _digest(item)}
                    for signer, item in zip(ordered_signers, pair)
                ],
                "go13": "HOLD",
            })
            for attest in root_attestations:
                if not isinstance(attest, dict) or not isinstance(
                    attest.get("payload"), dict):
                    return False, "ROOT_ATTESTATION_MALFORMED"
                proposed = attest["payload"]
                if proposed.get("epoch") != epoch:
                    continue
                signer = proposed.get("signer_id")
                if signer not in independent_observers or (epoch, signer) in found:
                    return False, "ROOT_WITNESS_DUPLICATE_OR_UNKNOWN"
                p = _signed(attest,
                    public_key=independent_observers[signer],
                    signer_id=signer, domain=ROOT_DOMAIN,
                    scope=ROOT_SCOPE, fields=ROOT_FIELDS)
                observed = _time(p["observed_at"])
                if (type(p["epoch"]) is not int or
                    type(p["event_count"]) is not int or
                    p["previous_root_sha256"] != previous or
                    p["custodian_checkpoint_sha256"] != combined or
                    p["event_count"] != count or
                    p["event_prefix_sha256"] != prefix or
                    p["go13"] != "HOLD" or
                    (observed - now).total_seconds() > 60 or
                    (epoch == independently_pinned_epoch and
                     (now - observed).total_seconds() > 300)):
                    return False, "ROOT_STATE_OR_TIME_DIVERGENCE"
                found.add((epoch, signer))
            if len([item for item in found if item[0] == epoch]) != 2:
                return False, "INCOMPLETE_INDEPENDENT_ROOT_ATTESTATION"
            previous = _digest({
                "version": 1, "epoch": epoch,
                "previous_root_sha256": previous,
                "custodian_checkpoint_sha256": combined,
                "event_count": count,
                "event_prefix_sha256": prefix,
                "go13": "HOLD",
            })
        if len(found) != len(root_attestations):
            return False, "EXTRANEOUS_ROOT_ATTESTATION"
        if previous != independently_pinned_root_sha256:
            return False, "HISTORICAL_ROOT_ROLLBACK_OR_SPLIT_VIEW"

        # Fork exhibits are authenticated evidence, never automatic approval.
        for exhibit in equivocation_proofs:
            if not isinstance(exhibit, dict) or set(exhibit) != {
                "signer_id", "epoch", "conflicting_checkpoint"}:
                return False, "FORK_EXHIBIT_MALFORMED"
            signer, epoch = exhibit["signer_id"], exhibit["epoch"]
            if (signer not in custodians or type(epoch) is not int
                or not 1 <= epoch <= independently_pinned_epoch):
                return False, "FORK_EXHIBIT_REFERENCE_INVALID"
            alternative = exhibit["conflicting_checkpoint"]
            alt = _signed(alternative, public_key=custodians[signer],
                signer_id=signer, domain=V78_DOMAIN, scope=V78_SCOPE,
                fields=V78_FIELDS)
            original = histories[signer][epoch - 1]
            first = original["payload"]
            if (type(alt["epoch"]) is not int or alt["epoch"] != epoch or
                alt["previous_checkpoint_sha256"] !=
                    first["previous_checkpoint_sha256"] or
                alt == first or _digest(alternative) == _digest(original) or
                alt["go13"] != "HOLD"):
                return False, "FORK_EXHIBIT_NOT_A_VALID_CONFLICT"
            return False, "CRYPTOGRAPHIC_EQUIVOCATION_PROVEN_HOLD"
        return True, "VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (ValueError, KeyError, TypeError, AttributeError,
            OverflowError, InvalidSignature):
        return False, "UNTRUSTED_OR_MALFORMED_HISTORICAL_ROOT_EVIDENCE"


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
