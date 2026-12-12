"""RIO v29.8 pinned federation membership registry; read-only HOLD.

Global uniqueness is relative to the complete externally anchored registry,
not proof that no other federation or split-view registry exists.
"""
import json
import sqlite3

from visitcard_v297_federated_quarantine import (
    verify_in_transaction as verify_federated, PASS as FEDERATED_PASS,
    membership_subject, MEMBERSHIP_DOMAIN, MAX_ENVELOPE,
)
from visitcard_v296_constitutional_readiness import MAX_CITADELS
from visitcard_v286_immutable_custody_handoff import _decode
from visitcard_v288_producer_journal import _hash, _history, ZERO
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v272_checkpoint_witness_succession import decoded
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V298-MEMBERSHIP-REGISTRY-EVENT\x00"
MAX_EVENTS = 2 * MAX_CITADELS
MAX_EVENT_BYTES = 8192
MAX_HISTORY_BYTES = 128 * 1024 * 1024
PASS = "VERIFIED_PINNED_MEMBERSHIP_REGISTRY_INFORMATIONAL_HOLD"


def subject(*, federation_id, sequence, previous_pin, action, membership,
            federation_keys, registry_keys):
    if (not _pin(federation_id) or not _pin(previous_pin)
            or type(sequence) is not int or not 1 <= sequence <= MAX_EVENTS
            or (sequence == 1) != (previous_pin == ZERO)
            or type(action) is not str or action not in ("ENROLL", "REVOKE")
            or type(membership) is not dict):
        raise ValueError("invalid registry event")
    return dict(version=1, scope="RIO-V29.8-MEMBERSHIP-REGISTRY-EVENT",
        federation_id=federation_id, sequence=sequence, previous_sha256=previous_pin,
        action=action, membership=membership,
        federation_roster_sha256=roster(federation_keys),
        registry_roster_sha256=roster(registry_keys), go13="HOLD", authorization="DENY")


def replay(*, federation_id, events, expected_count, expected_head,
           minimum_count, trusted_prefix_head, federation_keys,
           federation_roster_pin, registry_keys, registry_roster_pin):
    if (not all(_pin(p) for p in (federation_id, expected_head, trusted_prefix_head,
                                 federation_roster_pin, registry_roster_pin))
            or type(events) is not tuple or type(expected_count) is not int
            or type(minimum_count) is not int
            or not 1 <= minimum_count <= expected_count <= MAX_EVENTS
            or len(events) != expected_count
            or type(federation_keys) is not dict or type(registry_keys) is not dict):
        raise ValueError("invalid registry anchors")
    fk, rk = dict(federation_keys), dict(registry_keys)
    if roster(fk) != federation_roster_pin or roster(rk) != registry_roster_pin:
        raise ValueError("registry roster pin")
    if set(fk) & set(rk) or set(fk.values()) & set(rk.values()):
        raise ValueError("registry witness reuse")
    active = {}
    seen_memberships, seen_producers, seen_registries = set(), set(), set()
    head = ZERO
    total = 0
    for sequence, raw in enumerate(events, 1):
        if type(raw) is not bytes:
            raise ValueError("invalid event bytes")
        total += len(raw)
        if total > MAX_HISTORY_BYTES:
            raise ValueError("registry byte budget")
        envelope = _envelope(raw, MAX_EVENT_BYTES)
        payload = envelope["payload"]
        membership = payload["membership"]
        member_raw = _canonical(membership)
        if not 1 <= len(member_raw) <= MAX_ENVELOPE:
            raise ValueError("membership size")
        member_pin = _hash(member_raw)
        m = membership["payload"]
        expected_member = membership_subject(mundo=m["mundo"], citadel=m["citadel"],
            producer_id=m["producer_id"], registry_identity=m["registry_identity"],
            governance_roster_pin=m["governance_roster_sha256"],
            reviewer_roster_pin=m["reviewer_roster_sha256"], federation_keys=fk)
        verify_envelope(membership, member_pin, fk, MEMBERSHIP_DOMAIN, expected_member)
        expected = subject(federation_id=federation_id, sequence=sequence,
            previous_pin=head, action=payload["action"], membership=membership,
            federation_keys=fk, registry_keys=rk)
        pin = _hash(raw)
        verify_envelope(envelope, pin, rk, DOMAIN, expected)
        citadel, producer, identity = m["citadel"], m["producer_id"], m["registry_identity"]
        if payload["action"] == "ENROLL":
            if (citadel in active or member_pin in seen_memberships
                    or producer in seen_producers or identity in seen_registries
                    or len(active) >= MAX_CITADELS):
                raise ValueError("duplicate or retired federation identity")
            active[citadel] = (m["mundo"], member_pin, producer, identity)
            seen_memberships.add(member_pin)
            seen_producers.add(producer)
            seen_registries.add(identity)
        else:
            if active.get(citadel) != (m["mundo"], member_pin, producer, identity):
                raise ValueError("revocation does not match active membership")
            del active[citadel]
        head = pin
        if sequence == minimum_count and head != trusted_prefix_head:
            raise ValueError("registry trusted prefix divergence")
    if head != expected_head:
        raise ValueError("registry end anchor divergence")
    return active


def verify_in_transaction(*, db, federation_id, events, expected_count,
        expected_head, minimum_count, trusted_prefix_head, registry_keys,
        registry_roster_pin, **local):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "INVALID_MEMBERSHIP_REGISTRY_RUNTIME"
        if type(registry_keys) is not dict or type(local["federation_keys"]) is not dict:
            return False, "INVALID_MEMBERSHIP_REGISTRY"
        rk, fk = dict(registry_keys), dict(local["federation_keys"])
        local["federation_keys"] = fk
        active = replay(federation_id=federation_id, events=events,
            expected_count=expected_count, expected_head=expected_head,
            minimum_count=minimum_count, trusted_prefix_head=trusted_prefix_head,
            federation_keys=fk, federation_roster_pin=local["expected_federation_roster_sha256"],
            registry_keys=rk, registry_roster_pin=registry_roster_pin)
        entry = active.get(local["citadel"])
        if (entry is None or entry[:2] != (local["mundo"], local["expected_membership_sha256"])):
            return False, "MEMBERSHIP_NOT_ACTIVE_IN_REGISTRY"
        result = verify_federated(db=db, **local)
        if type(result) is not tuple or result != (True, FEDERATED_PASS) or result[0] is not True:
            return False, "MEMBERSHIP_FEDERATED_EVIDENCE_REFUSED"
        private = _decode(local["evidence_raw"])
        if entry[2:] != (private["producer_id"], private["registry_identity"]):
            return False, "MEMBERSHIP_LOCAL_IDENTITY_DIVERGENCE"
        names, public = set(local["reviewer_keys"]), set(local["reviewer_keys"].values())
        for field in ("checkpoint_keys", "initial_publisher_keys", "recovery_keys",
                      "constitution_keys", "governance_keys"):
            members = private[field]
            names.update(members)
            public.update(members.values())
        for field in ("rotations", "authority_rotations", "root_rotations"):
            for raw in private[field]:
                members = decoded(json.loads(raw)["incoming"]["payload"]["new_roster"])
                names.update(members)
                public.update(members.values())
        state = _history(db, private["producer_id"], private["registry_identity"])
        producer_pins = state["revoked"] | {state["policy"]["key_sha256"]}
        if (set(rk) & names or set(rk.values()) & public
                or any(_hash(key) in producer_pins for key in rk.values())):
            return False, "MEMBERSHIP_REGISTRY_WITNESS_ROLE_REUSE"
        return True, PASS
    except ERRORS:
        return False, "INVALID_MEMBERSHIP_REGISTRY"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_MEMBERSHIP_REGISTRY_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_MEMBERSHIP_REGISTRY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
