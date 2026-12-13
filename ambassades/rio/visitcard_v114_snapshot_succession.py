"""Offline snapshot witness roster succession. No execution or key activation."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V114-SNAPSHOT-SUCCESSION\x00"
SCOPE = "RIO-VISITCARD-V11.4-SNAPSHOT-SUCCESSION"
MAX_EPOCHS = 4096

def _roster(roster):
    if (type(roster) is not dict or len(roster) != 2 or
        any(type(n) is not str or not 1 <= len(n) <= 128 or
            type(k) is not str or len(k) != 64 or
            any(c not in "0123456789abcdef" for c in k)
            for n,k in roster.items()) or len(set(roster.values())) != 2):
        raise ValueError("invalid roster")
    return dict(roster)

def _verify(signatures, roster, payload, role):
    if type(signatures) is not dict or set(signatures) != set(roster):
        raise ValueError("incomplete quorum")
    for identity, key in roster.items():
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
            _sig(signatures[identity]),
            DOMAIN + role + b"\x00" + _canonical([identity, payload]))

def verify_snapshot_succession(*, initial_roster, pinned_initial_sha256,
                              history, previous_history, pinned_previous_sha256,
                              pinned_history_sha256, pinned_active_roster_sha256):
    """Replay full transitions. Pins must originate outside the supplied history."""
    try:
        roster = _roster(initial_roster)
        if _digest(roster) != pinned_initial_sha256:
            return False, "INITIAL_ROSTER_PIN_MISMATCH"
        if (type(history) is not list or type(previous_history) is not list or
            not 0 <= len(previous_history) <= len(history) <= MAX_EPOCHS or
            _digest(previous_history) != pinned_previous_sha256 or
            history[:len(previous_history)] != previous_history or
            _digest(history) != pinned_history_sha256):
            return False, "SNAPSHOT_SUCCESSION_ROLLBACK_OR_FORK"
        retired = set()
        previous = _digest({"scope": SCOPE, "initial_roster": roster})
        for seq, event in enumerate(history, 1):
            if type(event) is not dict or set(event) != {"payload","outgoing","incoming"}:
                raise ValueError("invalid transition")
            p = event["payload"]
            if (type(p) is not dict or set(p) != {"scope","version","sequence",
                "previous_sha256","old_roster_sha256","new_roster","go13"} or
                p["scope"] != SCOPE or type(p["version"]) is not int or p["version"] != 1 or
                type(p["sequence"]) is not int or p["sequence"] != seq or
                p["previous_sha256"] != previous or p["old_roster_sha256"] != _digest(roster)
                or p["go13"] != "HOLD"):
                raise ValueError("invalid transition binding")
            incoming = _roster(p["new_roster"])
            old_keys = set(roster.values())
            new_keys = set(incoming.values())
            if old_keys == new_keys or new_keys & retired:
                return False, "SNAPSHOT_KEY_REUSE_OR_NO_ROTATION"
            # A retained key must retain its identity.
            if any(k in old_keys and roster.get(n) != k for n,k in incoming.items()):
                return False, "SNAPSHOT_KEY_IDENTITY_REBINDING"
            _verify(event["outgoing"], roster, p, b"OUTGOING")
            _verify(event["incoming"], incoming, p, b"INCOMING")
            retired.update(old_keys - new_keys)
            roster = incoming
            previous = _digest(event)
        if _digest(roster) != pinned_active_roster_sha256:
            return False, "ACTIVE_ROSTER_PIN_MISMATCH"
        return True, "VERIFIED_SNAPSHOT_SUCCESSION_INFORMATIONAL_HOLD"
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError,
            RecursionError, InvalidSignature):
        return False, "INVALID_SNAPSHOT_SUCCESSION"

def execution_permitted(*args, **kwargs):
    return False
