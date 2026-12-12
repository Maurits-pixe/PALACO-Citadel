"""Offline checkpoint replay; independent pins required. Never grants authority."""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v101_archive_succession import verify_archive_succession, _verify, MAX_EPOCHS
from visitcard_v100_conflict_archive import verify_conflict_archive
from visitcard_v74_trusted_time import _digest

SCOPE = "RIO-VISITCARD-V10.2-ARCHIVE-REPLAY"
GENESIS = _digest({"scope": SCOPE, "go13": "HOLD"})

def verify_archive_replay(*, succession, checkpoints, previous_checkpoints,
                          pinned_previous_sha256, pinned_history_sha256,
                          trusted_runtime_by_generation=None):
    try:
        ok, reason = verify_archive_succession(**succession)
        if not ok:
            return False, "V101_" + reason
        transitions = succession["history"]
        if (type(checkpoints) is not list or type(previous_checkpoints) is not list
            or not 1 <= len(checkpoints) <= MAX_EPOCHS
            or len(previous_checkpoints) > len(checkpoints)
            or checkpoints[:len(previous_checkpoints)] != previous_checkpoints
            or _digest(previous_checkpoints) != pinned_previous_sha256
            or _digest(checkpoints) != pinned_history_sha256
            or len(checkpoints) != len(transitions)+1):
            return False, "CHECKPOINT_HISTORY_INVALID"
        if trusted_runtime_by_generation is not None and (
            type(trusted_runtime_by_generation) is not dict or
            any(type(k) is not int for k in trusted_runtime_by_generation) or
            set(trusted_runtime_by_generation) != set(range(len(checkpoints)))):
            return False, "RUNTIME_GENERATION_COVERAGE_INVALID"
        roster = succession["initial_roster"]
        previous = GENESIS
        previous_ledger = []
        previous_evidence = []
        for generation, entry in enumerate(checkpoints):
            if type(entry) is not dict or set(entry) != {
                "generation","archive","boundary_signatures"}:
                return False, "CHECKPOINT_SCHEMA_INVALID"
            if type(entry["generation"]) is not int or entry["generation"] != generation:
                return False, "CHECKPOINT_GENERATION_INVALID"
            archive = entry["archive"]
            if generation:
                transition = transitions[generation-1]
                incoming = transition["payload"]["new_roster"]
                boundary = {"scope": SCOPE, "generation": generation,
                    "previous_checkpoint_sha256": previous,
                    "transition_sha256": _digest(transition), "go13": "HOLD"}
                signatures = entry["boundary_signatures"]
                if type(signatures) is not dict or set(signatures) != {"outgoing","incoming"}:
                    return False, "BOUNDARY_SIGNATURES_INVALID"
                _verify(signatures["outgoing"], roster, boundary, b"V102-OUTGOING")
                _verify(signatures["incoming"], incoming, boundary, b"V102-INCOMING")
                roster = incoming
            elif entry["boundary_signatures"] != {}:
                return False, "GENESIS_BOUNDARY_INVALID"
            # Archive arguments use hex keys for JSON-compatible historical pins.
            if archive["archive_keys"] != roster or archive["previous_checkpoint_sha256"] != previous:
                return False, "GENERATION_KEY_OR_PREDECESSOR_MISMATCH"
            ledger = archive["v99_parameters"]["historical_conflict_ledger"]
            evidence = archive["alternate_observations"]
            if (ledger[:len(previous_ledger)] != previous_ledger
                or evidence[:len(previous_evidence)] != previous_evidence):
                return False, "HISTORICAL_CONFLICT_ERASURE"
            # v99 parameters include byte keys and datetime objects; the caller
            # supplies them in a JSON-compatible representation (see adapter).
            from visitcard_v102_archive_wire import decode_v99
            args = dict(archive)
            args["archive_keys"] = {n: bytes.fromhex(k) for n,k in roster.items()}
            args["v99_parameters"] = decode_v99(archive["v99_parameters"])
            if trusted_runtime_by_generation is not None:
                from visitcard_v111_runtime import bind_runtime
                bind_runtime(args["v99_parameters"], trusted_runtime_by_generation[generation])
            valid, verdict = verify_conflict_archive(**args)
            if not valid and verdict != "AUTHENTIC_CONFLICT_ARCHIVE_QUARANTINED":
                return False, "V100_" + verdict
            previous = archive["pinned_checkpoint_sha256"]
            previous_ledger = ledger
            previous_evidence = evidence
        if previous_ledger:
            return False, "HISTORICAL_ARCHIVE_QUARANTINED"
        return True, "VERIFIED_ARCHIVE_REPLAY_INFORMATIONAL_HOLD"
    except (sqlite3.Error, ValueError, TypeError, KeyError, AttributeError, IndexError,
            OverflowError, InvalidSignature, RecursionError):
        return False, "INVALID_ARCHIVE_REPLAY"

def execution_permitted(*args, **kwargs):
    return False
