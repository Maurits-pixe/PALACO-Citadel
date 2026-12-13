"""RIO v30.2 independently attested reconciliation receipts. HOLD only.

All verification and receipt insertion share one SQLite transaction.
A recorded candidate never resolves an incident or authorizes execution.
"""
import json
import sqlite3

from visitcard_v301_incident_anchors import verify_in_transaction as verify_anchors, PASS as ANCHOR_PASS
from visitcard_v300_federation_integrity import _audit, resolution_subject, RESOLUTION_DOMAIN
from visitcard_v299_registry_checkpoints import verify_in_transaction as verify_views, PASS as VIEWS_PASS
from visitcard_v286_immutable_custody_handoff import _decode
from visitcard_v288_producer_journal import _hash, _history
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v272_checkpoint_witness_succession import decoded
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V302-INDEPENDENT-RECONCILIATION\x00"
TABLE = "rio_v302_reconciliation_receipts"
MAX_RECEIPTS = 512
MAX_BYTES = 8192
RECORDED = "RECONCILIATION_ATTESTATION_RECORDED_HOLD"
ALREADY = "RECONCILIATION_ATTESTATION_ALREADY_RECORDED_HOLD"
PASS = "VERIFIED_RECONCILIATION_ATTESTATION_INFORMATIONAL_HOLD"


def subject(*, federation_id, incident_pin, incident_checkpoint_pin,
            incident_set_pin, resolution_pin, observation_a_pin, observation_b_pin,
            evidence_pin, membership_pin, attestor_keys):
    pins = dict(federation_id=federation_id, incident_sha256=incident_pin,
        incident_checkpoint_sha256=incident_checkpoint_pin, incident_set_sha256=incident_set_pin,
        resolution_sha256=resolution_pin, observation_a_sha256=observation_a_pin,
        observation_b_sha256=observation_b_pin, evidence_sha256=evidence_pin,
        membership_sha256=membership_pin)
    if not all(_pin(p) for p in pins.values()):
        raise ValueError("invalid attestation pins")
    return dict(version=1, scope="RIO-V30.2-INDEPENDENT-RECONCILIATION", **pins,
        attestor_roster_sha256=roster(attestor_keys), disposition="CANDIDATE_ONLY",
        go13="HOLD", authorization="DENY")


def _verified(db, anchors, current, attestor_keys, attestor_roster_pin,
              attestation_raw, expected_attestation_sha256):
    if (type(anchors) is not dict or type(current) is not dict
            or type(attestor_keys) is not dict or not _pin(attestor_roster_pin)
            or not _pin(expected_attestation_sha256)):
        raise ValueError("invalid configuration")
    anchors, current, keys = dict(anchors), dict(current), dict(attestor_keys)
    if "db" in anchors or "db" in current or roster(keys) != attestor_roster_pin:
        raise ValueError("invalid attestation configuration")
    for field in ("federation_keys", "registry_keys", "observer_a_keys", "observer_b_keys", "anchor_keys"):
        if type(anchors[field]) is not dict:
            raise ValueError("invalid anchor roster")
        anchors[field] = dict(anchors[field])
    old = current.pop("incident_config")
    if type(old) is not dict:
        raise ValueError("invalid incident config")
    old = dict(old)
    for field in ("federation_keys", "registry_keys", "observer_a_keys", "observer_b_keys", "reviewer_keys"):
        if type(current[field]) is not dict:
            raise ValueError("invalid current roster")
        current[field] = dict(current[field])
    for field in ("federation_id", "registry_roster_pin"):
        if not anchors[field] == old[field] == current[field]:
            raise ValueError("scope divergence")
    if not (anchors["federation_roster_pin"] == old["federation_roster_pin"]
            == current["expected_federation_roster_sha256"]):
        raise ValueError("federation divergence")
    for label in ("a","b"):
        field = f"expected_observer_{label}_roster_sha256"
        if not anchors[f"observer_{label}_pin"] == old[field] == current[field]:
            raise ValueError("observer divergence")
    if verify_anchors(db=db, **anchors) != (True, ANCHOR_PASS):
        raise ValueError("incident set refused")
    pin = current.pop("expected_incident_sha256")
    selected_pin = current.pop("selected_observation_pin")
    resolution_raw = current.pop("resolution_raw")
    resolution_pin = current.pop("expected_resolution_sha256")
    saved = _audit(db, pin, old)
    result = verify_views(db=db, **current)
    if type(result) is not tuple or result != (True, VIEWS_PASS) or result[0] is not True:
        raise ValueError("current evidence refused")
    selected = None
    highest = 0
    for obs in saved["observations"]:
        p = _envelope(bytes.fromhex(obs["raw_hex"]), MAX_BYTES)["payload"]
        highest = max(highest,p["count"])
        if obs["observation_sha256"] == selected_pin:
            selected = p
    if selected is None or current["expected_count"] <= highest:
        raise ValueError("no advancement")
    events = current["events"]
    if (_hash(events[selected["count"]-1]) != selected["head_sha256"]
            or _hash(events[selected["prefix_count"]-1]) != selected["prefix_sha256"]):
        raise ValueError("selected history divergence")
    expected = resolution_subject(federation_id=current["federation_id"],
        incident_pin=pin, selected_observation_pin=selected_pin,
        count=current["expected_count"], head=current["expected_head"],
        prefix_count=current["minimum_count"], prefix_head=current["trusted_prefix_head"],
        registry_keys=current["registry_keys"])
    verify_envelope(_envelope(resolution_raw, MAX_BYTES), resolution_pin,
                    current["registry_keys"], RESOLUTION_DOMAIN, expected)
    # Both new witness pairs must be separate from every local historical role.
    anchor = anchors["anchor_keys"]
    names, public = set(keys), set(keys.values())
    if names & set(anchor) or public & set(anchor.values()):
        raise ValueError("attestor and anchor reuse")
    names.update(anchor)
    public.update(anchor.values())
    private = _decode(current["evidence_raw"])
    groups = [current[f] for f in ("federation_keys","registry_keys","observer_a_keys",
                                  "observer_b_keys","reviewer_keys")]
    groups.extend(private[f] for f in ("checkpoint_keys","initial_publisher_keys",
                                      "recovery_keys","constitution_keys","governance_keys"))
    for field in ("rotations","authority_rotations","root_rotations"):
        for raw in private[field]:
            groups.append(decoded(json.loads(raw)["incoming"]["payload"]["new_roster"]))
    if any(names & set(g) or public & set(g.values()) for g in groups):
        raise ValueError("historical witness reuse")
    state = _history(db, private["producer_id"], private["registry_identity"])
    if any(_hash(key) in state["revoked"] | {state["policy"]["key_sha256"]} for key in public):
        raise ValueError("producer witness reuse")
    expected = subject(federation_id=current["federation_id"], incident_pin=pin,
        incident_checkpoint_pin=anchors["expected_checkpoint_sha256"],
        incident_set_pin=anchors["expected_set_sha256"], resolution_pin=resolution_pin,
        observation_a_pin=current["expected_observation_a_sha256"],
        observation_b_pin=current["expected_observation_b_sha256"],
        evidence_pin=current["expected_evidence_sha256"],
        membership_pin=current["expected_membership_sha256"], attestor_keys=keys)
    verify_envelope(_envelope(attestation_raw, MAX_BYTES), expected_attestation_sha256,
                    keys, DOMAIN, expected)
    return pin, attestation_raw


def _stored(db, pin):
    rows = db.execute("SELECT CASE WHEN length(attestation)<=8192 THEN attestation ELSE NULL END"
        " FROM main."+TABLE+" WHERE incident_pin=? LIMIT 2",(pin,)).fetchall()
    if not rows:
        return None
    if len(rows) != 1 or type(rows[0][0]) is not bytes:
        raise ValueError("invalid receipt storage")
    return rows[0][0]


def record(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_RECONCILIATION_ATTESTATION_RUNTIME"
    try:
        db.execute("BEGIN IMMEDIATE")
        pin, raw = _verified(db, **config)
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (incident_pin TEXT PRIMARY KEY NOT NULL, attestation BLOB NOT NULL"
            " CHECK(length(attestation) BETWEEN 1 AND 8192))")
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v302_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+
                " BEGIN SELECT RAISE(ABORT,'append only'); END")
        stored = _stored(db,pin)
        if stored is not None:
            if stored != raw:
                return False, "RECONCILIATION_ATTESTATION_CONFLICT"
            db.commit()
            return True, ALREADY
        if db.execute("SELECT count(*) FROM main."+TABLE).fetchone()[0] >= MAX_RECEIPTS:
            return False, "RECONCILIATION_ATTESTATION_CAPACITY"
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?)",(pin,raw))
        if _stored(db,pin) != raw:
            return False, "RECONCILIATION_ATTESTATION_READBACK_DIVERGENCE"
        db.commit()
        return True, RECORDED
    except ERRORS:
        return False, "INVALID_RECONCILIATION_ATTESTATION"
    finally:
        if db.in_transaction:
            db.rollback()


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_RECONCILIATION_ATTESTATION_RUNTIME"
    try:
        db.execute("BEGIN")
        pin, raw = _verified(db, **config)
        if _stored(db,pin) != raw:
            return False, "RECONCILIATION_ATTESTATION_STORAGE_DIVERGENCE"
        return True, PASS
    except ERRORS:
        return False, "INVALID_RECONCILIATION_ATTESTATION"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
