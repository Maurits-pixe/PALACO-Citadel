"""RIO v29.7 federated readiness and pinned quarantine-set audit.

Read-only, one dedicated tenant database. External membership and set
anchors are trust inputs. No positive result permits execution.
"""
import json
import re
import sqlite3

from visitcard_v296_constitutional_readiness import (
    _assess, _scope, _report, TABLE, MAX_INCIDENTS, INCIDENT_DOMAIN,
)
from visitcard_v286_immutable_custody_handoff import _decode, MAX_WIRE_BYTES
from visitcard_v288_producer_journal import _hash, _history
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v272_checkpoint_witness_succession import decoded
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

MEMBERSHIP_DOMAIN = b"PALACO-RIO-V297-FEDERATED-MEMBERSHIP\x00"
CHECKPOINT_DOMAIN = b"PALACO-RIO-V297-QUARANTINE-CHECKPOINT\x00"
SET_DOMAIN = b"PALACO-RIO-V297-QUARANTINE-SET\x00"
MAX_ENVELOPE = 8192
PASS = "VERIFIED_FEDERATED_READINESS_INFORMATIONAL_HOLD"


def set_pin(pins):
    if (type(pins) is not tuple or len(pins) > MAX_INCIDENTS
            or not all(_pin(p) for p in pins)
            or tuple(sorted(set(pins))) != pins):
        raise ValueError("invalid quarantine set")
    return _hash(SET_DOMAIN + _canonical(list(pins)))


def membership_subject(*, mundo, citadel, producer_id, registry_identity,
                       governance_roster_pin, reviewer_roster_pin, federation_keys):
    if (not _scope(mundo, citadel)
            or not all(_pin(p) for p in (producer_id, registry_identity,
                                         governance_roster_pin, reviewer_roster_pin))):
        raise ValueError("invalid tenant membership")
    return dict(version=1, scope="RIO-V29.7-TENANT-MEMBERSHIP",
        mundo=mundo, citadel=citadel, producer_id=producer_id,
        registry_identity=registry_identity, governance_roster_sha256=governance_roster_pin,
        reviewer_roster_sha256=reviewer_roster_pin,
        federation_roster_sha256=roster(federation_keys), go13="HOLD", authorization="DENY")


def checkpoint_subject(*, membership_pin, pins, previous_pins, federation_keys):
    if not _pin(membership_pin):
        raise ValueError("invalid membership pin")
    current, previous = set_pin(pins), set_pin(previous_pins)
    if not set(previous_pins) <= set(pins):
        raise ValueError("quarantine history rollback")
    return dict(version=1, scope="RIO-V29.7-QUARANTINE-CHECKPOINT",
        membership_sha256=membership_pin, count=len(pins), set_sha256=current,
        previous_count=len(previous_pins), previous_set_sha256=previous,
        federation_roster_sha256=roster(federation_keys), go13="HOLD", authorization="DENY")


def _local_pins(db, mundo, citadel):
    if not db.in_transaction or not _scope(mundo, citadel):
        raise ValueError("invalid audit runtime")
    objects = db.execute("SELECT type FROM main.sqlite_master WHERE name=?",
                         (TABLE,)).fetchall()
    if not objects:
        return ()
    if objects != [("table",)]:
        raise ValueError("invalid quarantine storage")
    rows = db.execute("SELECT pin, CASE WHEN length(report)<=8192 THEN report "
        "ELSE NULL END FROM main."+TABLE+" ORDER BY pin LIMIT ?",
        (MAX_INCIDENTS+1,)).fetchall()
    if len(rows) > MAX_INCIDENTS:
        raise ValueError("quarantine capacity")
    pins = []
    for pin, raw in rows:
        if (not _pin(pin) or type(raw) is not bytes or not 1 <= len(raw) <= 8192
                or _hash(INCIDENT_DOMAIN+raw) != pin):
            raise ValueError("quarantine digest")
        p = _envelope(raw, 8192)
        if (type(p.get("mundo")) is not int or type(p.get("citadel")) is not int
                or (p["mundo"], p["citadel"]) != (mundo, citadel)
                or not _pin(p["expected_evidence_sha256"])
                or any(v is not None and not _pin(v)
                    for v in (p["observed_evidence_sha256"], p["review_sha256"]))
                or type(p["reason"]) is not str
                or not re.fullmatch(r"[A-Z0-9_]{1,100}", p["reason"])):
            raise ValueError("quarantine scope or report")
        expected = _report(mundo, citadel, p["expected_evidence_sha256"],
            p["observed_evidence_sha256"], p["review_sha256"], p["reason"])
        if _canonical(expected) != raw:
            raise ValueError("quarantine report divergence")
        pins.append(pin)
    result = tuple(pins)
    set_pin(result)
    return result


def verify_in_transaction(*, db, mundo, citadel, evidence_raw, expected_evidence_sha256,
        review_raw, expected_review_sha256, reviewer_keys, expected_reviewer_roster_sha256,
        federation_keys, expected_federation_roster_sha256,
        membership_raw, expected_membership_sha256,
        checkpoint_raw, expected_checkpoint_sha256,
        previous_pins, expected_previous_set_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "INVALID_FEDERATED_RUNTIME"
        if (not _scope(mundo, citadel)
                or type(evidence_raw) is not bytes or not 1 <= len(evidence_raw) <= MAX_WIRE_BYTES
                or not all(_pin(p) for p in (expected_evidence_sha256,
                    expected_federation_roster_sha256, expected_membership_sha256,
                    expected_checkpoint_sha256, expected_previous_set_sha256))
                or type(federation_keys) is not dict or len(federation_keys) != 2
                or type(reviewer_keys) is not dict or len(reviewer_keys) != 2):
            return False, "INVALID_FEDERATED_EVIDENCE"
        keys, reviewers = dict(federation_keys), dict(reviewer_keys)
        if roster(keys) != expected_federation_roster_sha256:
            return False, "FEDERATION_ROSTER_DIVERGENCE"
        if roster(reviewers) != expected_reviewer_roster_sha256:
            return False, "FEDERATION_REVIEWER_ROSTER_DIVERGENCE"
        if _hash(evidence_raw) != expected_evidence_sha256:
            return False, "FEDERATION_EVIDENCE_PIN_DIVERGENCE"
        private = _decode(evidence_raw)
        if type(private) is not dict or "db" in private:
            return False, "INVALID_FEDERATED_EVIDENCE"
        expected = membership_subject(mundo=mundo, citadel=citadel,
            producer_id=private["producer_id"], registry_identity=private["registry_identity"],
            governance_roster_pin=private["governance_roster_pin"],
            reviewer_roster_pin=expected_reviewer_roster_sha256, federation_keys=keys)
        membership = _envelope(membership_raw, MAX_ENVELOPE)
        verify_envelope(membership, expected_membership_sha256, keys, MEMBERSHIP_DOMAIN, expected)
        if set_pin(previous_pins) != expected_previous_set_sha256:
            return False, "QUARANTINE_PREVIOUS_ANCHOR_DIVERGENCE"
        pins = _local_pins(db, mundo, citadel)
        if not set(previous_pins) <= set(pins):
            return False, "QUARANTINE_SET_ROLLBACK"
        expected = checkpoint_subject(membership_pin=expected_membership_sha256,
            pins=pins, previous_pins=previous_pins, federation_keys=keys)
        checkpoint = _envelope(checkpoint_raw, MAX_ENVELOPE)
        verify_envelope(checkpoint, expected_checkpoint_sha256, keys, CHECKPOINT_DOMAIN, expected)
        report = _assess(db=db, mundo=mundo, citadel=citadel, evidence_raw=evidence_raw,
            expected_evidence_sha256=expected_evidence_sha256, review_raw=review_raw,
            expected_review_sha256=expected_review_sha256, reviewer_keys=reviewers,
            expected_reviewer_roster_sha256=expected_reviewer_roster_sha256)
        if (type(report) is not dict or report.get("technical_status") != "VERIFIED"
                or report.get("reason") != "CONSTITUTIONAL_EVIDENCE_VERIFIED_HOLD"
                or report.get("go13") != "HOLD" or report.get("authorization") != "DENY"
                or report.get("execution_permitted") is not False):
            return False, "FEDERATION_READINESS_QUARANTINED"
        names, public = set(reviewers), set(reviewers.values())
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
        if (set(keys) & names or set(keys.values()) & public
                or any(_hash(key) in producer_pins for key in keys.values())):
            return False, "FEDERATION_WITNESS_ROLE_REUSE"
        return True, PASS
    except ERRORS:
        return False, "INVALID_FEDERATED_EVIDENCE"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_FEDERATED_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_FEDERATED_EVIDENCE"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
