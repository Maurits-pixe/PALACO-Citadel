"""RIO v30.0 durable signed split-view evidence and reconciliation review.

Local append-only evidence, external pins required. No resolution deletes
evidence or releases GO-13. Conflicting claims are not proof of actual forks.
"""
import sqlite3

from visitcard_v299_registry_checkpoints import (
    _observe, verify_in_transaction as verify_views, PASS as VIEWS_PASS,
)
from visitcard_v298_membership_registry import MAX_EVENTS
from visitcard_v288_producer_journal import _hash
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

TABLE = "rio_v300_split_view_incidents"
MAX_INCIDENTS = 512
MAX_INCIDENT_BYTES = 65536
INCIDENT_DOMAIN = b"PALACO-RIO-V300-SPLIT-VIEW-INCIDENT\x00"
RESOLUTION_DOMAIN = b"PALACO-RIO-V300-RECONCILIATION-REVIEW\x00"
RECORDED = "SPLIT_VIEW_INCIDENT_RECORDED_HOLD"
ALREADY = "SPLIT_VIEW_INCIDENT_ALREADY_RECORDED_HOLD"
AUDITED = "VERIFIED_SIGNED_CONFLICT_INFORMATIONAL_HOLD"
PASS = "VERIFIED_RECONCILIATION_CANDIDATE_INFORMATIONAL_HOLD"


def incident(*, federation_id, federation_keys, federation_roster_pin,
             registry_keys, registry_roster_pin, observer_a_keys, observer_b_keys,
             expected_observer_a_roster_sha256, expected_observer_b_roster_sha256,
             observation_a_raw, observation_b_raw, expected_observation_a_sha256,
             expected_observation_b_sha256):
    if not all(_pin(p) for p in (federation_id, federation_roster_pin,
            registry_roster_pin, expected_observer_a_roster_sha256,
            expected_observer_b_roster_sha256, expected_observation_a_sha256,
            expected_observation_b_sha256)):
        raise ValueError("invalid incident anchors")
    names, public = set(), set()
    for keys, pin in ((federation_keys, federation_roster_pin),
            (registry_keys, registry_roster_pin),
            (observer_a_keys, expected_observer_a_roster_sha256),
            (observer_b_keys, expected_observer_b_roster_sha256)):
        if (roster(keys) != pin or names & set(keys) or public & set(keys.values())):
            raise ValueError("incident witness reuse or roster divergence")
        names.update(keys)
        public.update(keys.values())
    common = dict(federation_id=federation_id, federation_roster_pin=federation_roster_pin,
                  registry_roster_pin=registry_roster_pin)
    observations = []
    for raw, pin, keys in ((observation_a_raw, expected_observation_a_sha256, observer_a_keys),
                           (observation_b_raw, expected_observation_b_sha256, observer_b_keys)):
        view = _observe(raw, pin, keys, common)
        observations.append((roster(keys), pin, raw, view))
    observations.sort(key=lambda item: item[0])
    a, b = (item[3] for item in observations)
    conflicts = sorted({ca for ca, ha in (a[:2], a[2:])
                        for cb, hb in (b[:2], b[2:]) if ca == cb and ha != hb})
    if not conflicts:
        raise ValueError("no authenticated common-height conflict")
    payload = dict(version=1, scope="RIO-V30.0-SPLIT-VIEW-INCIDENT", **common,
        observations=[dict(roster_sha256=r, observation_sha256=p, raw_hex=raw.hex())
                      for r, p, raw, _ in observations],
        conflict_heights=conflicts, go13="HOLD", authorization="DENY")
    raw = _canonical(payload)
    if len(raw) > MAX_INCIDENT_BYTES:
        raise ValueError("incident too large")
    return raw, _hash(INCIDENT_DOMAIN + raw)


def _stored(db, pin):
    if not _pin(pin):
        raise ValueError("invalid incident pin")
    rows = db.execute("SELECT CASE WHEN length(evidence)<=65536 THEN evidence ELSE NULL END"
        " FROM main."+TABLE+" WHERE pin=? LIMIT 2", (pin,)).fetchall()
    if not rows:
        return None
    if len(rows) != 1 or type(rows[0][0]) is not bytes:
        raise ValueError("invalid stored evidence")
    return rows[0][0]


def record(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_INCIDENT_RUNTIME", None
    try:
        raw, pin = incident(**config)
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (pin TEXT PRIMARY KEY NOT NULL, evidence BLOB NOT NULL"
            " CHECK(length(evidence) BETWEEN 1 AND 65536))")
        for action in ("UPDATE", "DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v300_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+
                " BEGIN SELECT RAISE(ABORT,'append only'); END")
        stored = _stored(db, pin)
        if stored is not None:
            if stored != raw:
                return False, "INCIDENT_STORAGE_CONFLICT", None
            db.commit()
            return True, ALREADY, pin
        if db.execute("SELECT count(*) FROM main."+TABLE).fetchone()[0] >= MAX_INCIDENTS:
            return False, "INCIDENT_CAPACITY", None
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?)", (pin, raw))
        if _stored(db, pin) != raw:
            return False, "INCIDENT_READBACK_DIVERGENCE", None
        db.commit()
        return True, RECORDED, pin
    except ERRORS:
        return False, "INVALID_SPLIT_VIEW_INCIDENT", None
    finally:
        if db.in_transaction:
            db.rollback()


def _audit(db, pin, config):
    raw, expected = incident(**config)
    if expected != pin or _stored(db, pin) != raw:
        raise ValueError("incident anchor or storage divergence")
    return _envelope(raw, MAX_INCIDENT_BYTES)


def audit(*, db, expected_incident_sha256, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_INCIDENT_RUNTIME"
    try:
        db.execute("BEGIN")
        _audit(db, expected_incident_sha256, config)
        return True, AUDITED
    except ERRORS:
        return False, "INVALID_OR_MISSING_INCIDENT"
    finally:
        if db.in_transaction:
            db.rollback()


def resolution_subject(*, federation_id, incident_pin, selected_observation_pin,
                       count, head, prefix_count, prefix_head, registry_keys):
    if (not all(_pin(p) for p in (federation_id, incident_pin, selected_observation_pin,
                                  head, prefix_head))
            or type(count) is not int or type(prefix_count) is not int
            or not 1 <= prefix_count <= count <= MAX_EVENTS):
        raise ValueError("invalid resolution subject")
    return dict(version=1, scope="RIO-V30.0-RECONCILIATION-REVIEW",
        federation_id=federation_id, incident_sha256=incident_pin,
        selected_observation_sha256=selected_observation_pin,
        count=count, head_sha256=head, prefix_count=prefix_count, prefix_sha256=prefix_head,
        registry_roster_sha256=roster(registry_keys), disposition="CANDIDATE_ONLY",
        go13="HOLD", authorization="DENY")


def reconcile(*, db, expected_incident_sha256, incident_config,
              selected_observation_pin, resolution_raw, expected_resolution_sha256,
              **current):
    """Read-only review of a later verified history extending one disputed view."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_RECONCILIATION_RUNTIME"
    try:
        if type(incident_config) is not dict:
            return False, "INVALID_RECONCILIATION_EVIDENCE"
        old = dict(incident_config)
        db.execute("BEGIN")
        saved = _audit(db, expected_incident_sha256, old)
        for field in ("federation_id", "registry_roster_pin",
                      "expected_observer_a_roster_sha256", "expected_observer_b_roster_sha256"):
            if current[field] != old[field]:
                return False, "RECONCILIATION_SCOPE_DIVERGENCE"
        if current["expected_federation_roster_sha256"] != old["federation_roster_pin"]:
            return False, "RECONCILIATION_SCOPE_DIVERGENCE"
        result = verify_views(db=db, **current)
        if type(result) is not tuple or result != (True, VIEWS_PASS) or result[0] is not True:
            return False, "RECONCILIATION_CURRENT_EVIDENCE_REFUSED"
        selected = None
        highest = 0
        for observation in saved["observations"]:
            raw = bytes.fromhex(observation["raw_hex"])
            p = _envelope(raw, 8192)["payload"]
            highest = max(highest, p["count"])
            if observation["observation_sha256"] == selected_observation_pin:
                selected = p
        if selected is None or current["expected_count"] <= highest:
            return False, "RECONCILIATION_NO_ADVANCEMENT"
        events = current["events"]
        if (_hash(events[selected["count"]-1]) != selected["head_sha256"]
                or _hash(events[selected["prefix_count"]-1]) != selected["prefix_sha256"]):
            return False, "RECONCILIATION_SELECTED_HISTORY_DIVERGENCE"
        expected = resolution_subject(federation_id=current["federation_id"],
            incident_pin=expected_incident_sha256, selected_observation_pin=selected_observation_pin,
            count=current["expected_count"], head=current["expected_head"],
            prefix_count=current["minimum_count"], prefix_head=current["trusted_prefix_head"],
            registry_keys=current["registry_keys"])
        verify_envelope(_envelope(resolution_raw, 8192), expected_resolution_sha256,
                        current["registry_keys"], RESOLUTION_DOMAIN, expected)
        return True, PASS
    except ERRORS:
        return False, "INVALID_RECONCILIATION_EVIDENCE"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
