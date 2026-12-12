"""RIO v29.9 independent federation checkpoint comparison; HOLD only.

Detect signed divergent views among supplied observations. No network
gossip, freshness oracle, global consensus or execution permission.
"""
import json
import sqlite3

from visitcard_v298_membership_registry import (
    verify_in_transaction as verify_registry, PASS as REGISTRY_PASS, MAX_EVENTS,
)
from visitcard_v288_producer_journal import _hash, _history
from visitcard_v286_immutable_custody_handoff import _decode
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v272_checkpoint_witness_succession import decoded
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V299-INDEPENDENT-REGISTRY-CHECKPOINT\x00"
MAX_CHECKPOINT_BYTES = 8192
PASS = "VERIFIED_INDEPENDENT_REGISTRY_VIEWS_INFORMATIONAL_HOLD"


def subject(*, federation_id, count, head, prefix_count, prefix_head,
            federation_roster_pin, registry_roster_pin, observer_keys):
    if (not all(_pin(p) for p in (federation_id, head, prefix_head,
                federation_roster_pin, registry_roster_pin))
            or type(count) is not int or type(prefix_count) is not int
            or not 1 <= prefix_count <= count <= MAX_EVENTS
            or (count == prefix_count and head != prefix_head)):
        raise ValueError("invalid registry observation")
    return dict(version=1, scope="RIO-V29.9-INDEPENDENT-REGISTRY-CHECKPOINT",
        federation_id=federation_id, count=count, head_sha256=head,
        prefix_count=prefix_count, prefix_sha256=prefix_head,
        federation_roster_sha256=federation_roster_pin,
        registry_roster_sha256=registry_roster_pin,
        observer_roster_sha256=roster(observer_keys), go13="HOLD", authorization="DENY")


def _observe(raw, pin, keys, common):
    envelope = _envelope(raw, MAX_CHECKPOINT_BYTES)
    payload = envelope["payload"]
    expected = subject(**common, count=payload["count"], head=payload["head_sha256"],
        prefix_count=payload["prefix_count"], prefix_head=payload["prefix_sha256"],
        observer_keys=keys)
    verify_envelope(envelope, pin, keys, DOMAIN, expected)
    return (expected["count"], expected["head_sha256"],
            expected["prefix_count"], expected["prefix_sha256"])


def verify_in_transaction(*, db, observer_a_keys, observer_b_keys,
        expected_observer_a_roster_sha256, expected_observer_b_roster_sha256,
        observation_a_raw, observation_b_raw, expected_observation_a_sha256,
        expected_observation_b_sha256, **registry):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "INVALID_REGISTRY_OBSERVATION_RUNTIME"
        if (type(observer_a_keys) is not dict or type(observer_b_keys) is not dict
                or not all(_pin(p) for p in (expected_observer_a_roster_sha256,
                    expected_observer_b_roster_sha256, expected_observation_a_sha256,
                    expected_observation_b_sha256))):
            return False, "INVALID_REGISTRY_OBSERVATION"
        a, b = dict(observer_a_keys), dict(observer_b_keys)
        if (roster(a) != expected_observer_a_roster_sha256
                or roster(b) != expected_observer_b_roster_sha256):
            return False, "REGISTRY_OBSERVER_ROSTER_DIVERGENCE"
        names, public = set(a), set(a.values())
        if names & set(b) or public & set(b.values()):
            return False, "REGISTRY_OBSERVER_ROLE_REUSE"
        names.update(b)
        public.update(b.values())
        for field in ("federation_keys", "registry_keys", "reviewer_keys"):
            if type(registry[field]) is not dict:
                return False, "INVALID_REGISTRY_OBSERVATION"
            members = dict(registry[field])
            registry[field] = members
            if names & set(members) or public & set(members.values()):
                return False, "REGISTRY_OBSERVER_ROLE_REUSE"
        common = dict(federation_id=registry["federation_id"],
            federation_roster_pin=registry["expected_federation_roster_sha256"],
            registry_roster_pin=registry["registry_roster_pin"])
        view_a = _observe(observation_a_raw, expected_observation_a_sha256, a, common)
        view_b = _observe(observation_b_raw, expected_observation_b_sha256, b, common)
        # Compare only authenticated observations. Different heights alone
        # are not evidence of equivocation; same-height different heads are.
        for count_a, head_a in (view_a[:2], view_a[2:]):
            for count_b, head_b in (view_b[:2], view_b[2:]):
                if count_a == count_b and head_a != head_b:
                    return False, "REGISTRY_AUTHENTICATED_SPLIT_VIEW"
        if view_a != view_b:
            return False, "REGISTRY_OBSERVATION_NOT_SYNCHRONIZED"
        expected = (registry["expected_count"], registry["expected_head"],
                    registry["minimum_count"], registry["trusted_prefix_head"])
        # Exact integer types are required by the underlying replay.
        if view_a != expected:
            return False, "REGISTRY_OBSERVATION_LOCAL_ANCHOR_DIVERGENCE"
        result = verify_registry(db=db, **registry)
        if type(result) is not tuple or result != (True, REGISTRY_PASS) or result[0] is not True:
            return False, "REGISTRY_OBSERVATION_EVIDENCE_REFUSED"
        private = _decode(registry["evidence_raw"])
        for field in ("checkpoint_keys", "initial_publisher_keys", "recovery_keys",
                      "constitution_keys", "governance_keys"):
            members = private[field]
            if names & set(members) or public & set(members.values()):
                return False, "REGISTRY_OBSERVER_ROLE_REUSE"
        for field in ("rotations", "authority_rotations", "root_rotations"):
            for raw in private[field]:
                members = decoded(json.loads(raw)["incoming"]["payload"]["new_roster"])
                if names & set(members) or public & set(members.values()):
                    return False, "REGISTRY_OBSERVER_ROLE_REUSE"
        state = _history(db, private["producer_id"], private["registry_identity"])
        producer_pins = state["revoked"] | {state["policy"]["key_sha256"]}
        if any(_hash(key) in producer_pins for key in public):
            return False, "REGISTRY_OBSERVER_ROLE_REUSE"
        return True, PASS
    except ERRORS:
        return False, "INVALID_REGISTRY_OBSERVATION"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_REGISTRY_OBSERVATION_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_REGISTRY_OBSERVATION"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
