"""RIO v29.6 unified evidence readiness and local quarantine receipts.

A signed review binds immutable verifier inputs to an explicit tenant scope.
No review or positive technical result grants operational authority.
"""
import json
import re
import sqlite3

from visitcard_v295_governance_root import verify_in_transaction as verify_root, PASS as ROOT_PASS
from visitcard_v286_immutable_custody_handoff import _decode, MAX_WIRE_BYTES
from visitcard_v288_producer_journal import _history, _hash
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v272_checkpoint_witness_succession import decoded
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V296-INDEPENDENT-READINESS-REVIEW\x00"
INCIDENT_DOMAIN = b"PALACO-RIO-V296-QUARANTINE-RECEIPT\x00"
MAX_MUNDOS = 4444
MAX_CITADELS = 22220
MAX_REVIEW_BYTES = 8192
MAX_INCIDENTS = 512
TABLE = "rio_v296_quarantine_receipts"
BLOCKERS = (
    "EXTERNAL_GOVERNANCE_ENROLLMENT_UNVERIFIED",
    "INDEPENDENT_OPERATOR_CUSTODY_UNVERIFIED",
    "EXTERNAL_ANCHOR_FRESHNESS_AND_PUBLICATION_UNVERIFIED",
    "HISTORICAL_RAW_PACKAGE_RETENTION_UNVERIFIED",
    "PRODUCTION_SCALE_AND_RUNTIME_INTEGRATION_UNVERIFIED",
    "GO13_RELEASE_NOT_AUTHORIZED",
)


def _scope(mundo, citadel):
    return (type(mundo) is int and 1 <= mundo <= MAX_MUNDOS
            and type(citadel) is int and 1 <= citadel <= MAX_CITADELS)


def subject(*, mundo, citadel, producer_id, registry_identity, evidence_sha256,
            reviewer_keys):
    if (not _scope(mundo, citadel)
            or not all(_pin(p) for p in (producer_id, registry_identity, evidence_sha256))):
        raise ValueError("invalid review scope")
    return dict(version=1, scope="RIO-V29.6-READINESS-REVIEW",
        mundo=mundo, citadel=citadel, producer_id=producer_id,
        registry_identity=registry_identity, evidence_sha256=evidence_sha256,
        reviewer_roster_sha256=roster(reviewer_keys), purpose="EVIDENCE_ONLY",
        go13="HOLD", authorization="DENY")


def _reason(result):
    if (type(result) is tuple and len(result) == 2 and result[0] is False
            and type(result[1]) is str and re.fullmatch(r"[A-Z0-9_]{1,100}", result[1])):
        return result[1]
    return "UNEXPECTED_ROOT_VERIFIER_RESULT"


def _report(mundo, citadel, expected, observed, review, reason, verified=False):
    return dict(version=1, scope="RIO-V29.6-READINESS-REPORT",
        mundo=mundo if type(mundo) is int and 1 <= mundo <= MAX_MUNDOS else None,
        citadel=citadel if type(citadel) is int and 1 <= citadel <= MAX_CITADELS else None,
        expected_evidence_sha256=expected if _pin(expected) else None,
        observed_evidence_sha256=observed, review_sha256=review,
        technical_status="VERIFIED" if verified else "QUARANTINED",
        reason=reason, go13="HOLD", authorization="DENY",
        execution_permitted=False, blockers=list(BLOCKERS))


def _assess(*, db, mundo, citadel, evidence_raw, expected_evidence_sha256,
            review_raw, expected_review_sha256, reviewer_keys, expected_reviewer_roster_sha256):
    observed = review = None

    def report(reason, verified=False):
        return _report(mundo, citadel, expected_evidence_sha256, observed, review, reason, verified)

    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return report("INVALID_READINESS_RUNTIME")
        if (not _scope(mundo, citadel) or not _pin(expected_evidence_sha256)
                or not _pin(expected_review_sha256) or not _pin(expected_reviewer_roster_sha256)
                or type(evidence_raw) is not bytes or not 1 <= len(evidence_raw) <= MAX_WIRE_BYTES
                or type(review_raw) is not bytes or not 1 <= len(review_raw) <= MAX_REVIEW_BYTES
                or type(reviewer_keys) is not dict or len(reviewer_keys) != 2):
            return report("INVALID_READINESS_INPUT")
        observed, review = _hash(evidence_raw), _hash(review_raw)
        if observed != expected_evidence_sha256:
            return report("READINESS_EVIDENCE_PIN_DIVERGENCE")
        if review != expected_review_sha256:
            return report("READINESS_REVIEW_PIN_DIVERGENCE")
        keys = dict(reviewer_keys)
        if roster(keys) != expected_reviewer_roster_sha256:
            return report("READINESS_REVIEWER_ROSTER_DIVERGENCE")
        private = _decode(evidence_raw)
        if "db" in private:
            return report("INVALID_READINESS_INPUT")
        expected = subject(mundo=mundo, citadel=citadel,
            producer_id=private["producer_id"], registry_identity=private["registry_identity"],
            evidence_sha256=observed, reviewer_keys=keys)
        envelope = json.loads(review_raw.decode("utf-8"))
        if _canonical(envelope) != review_raw:
            return report("NONCANONICAL_READINESS_REVIEW")
        verify_envelope(envelope, review, keys, DOMAIN, expected)
        result = verify_root(db=db, **private)
        if result != (True, ROOT_PASS) or type(result) is not tuple or result[0] is not True:
            return report(_reason(result))
        # Reserve all historical role keys, not just the current rosters.
        names, public = set(), set()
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
            return report("READINESS_REVIEWER_ROLE_REUSE")
        return report("CONSTITUTIONAL_EVIDENCE_VERIFIED_HOLD", True)
    except ERRORS:
        return report("INVALID_CONSTITUTIONAL_READINESS_EVIDENCE")


def inspect(*, db, mundo, citadel, expected_evidence_sha256, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return _report(mundo, citadel, expected_evidence_sha256, None, None,
                       "INVALID_READINESS_RUNTIME")
    try:
        db.execute("BEGIN")
        return _assess(db=db, mundo=mundo, citadel=citadel,
                       expected_evidence_sha256=expected_evidence_sha256, **config)
    except ERRORS:
        return _report(mundo, citadel, expected_evidence_sha256, None, None,
                       "INVALID_READINESS_RUNTIME")
    finally:
        if db.in_transaction:
            db.rollback()


def assess_and_record(*, db, mundo, citadel, expected_evidence_sha256, **config):
    """Return (report, local receipt status); only quarantines are written."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return (_report(mundo, citadel, expected_evidence_sha256, None, None,
                        "INVALID_READINESS_RUNTIME"), "NOT_RECORDED")
    report = _report(mundo, citadel, expected_evidence_sha256, None, None,
                     "INVALID_READINESS_RUNTIME")
    try:
        db.execute("BEGIN IMMEDIATE")
        report = _assess(db=db, mundo=mundo, citadel=citadel,
                         expected_evidence_sha256=expected_evidence_sha256, **config)
        if report["technical_status"] == "VERIFIED":
            return report, "NOT_REQUIRED"
        if not _scope(mundo, citadel) or not _pin(expected_evidence_sha256):
            return report, "NOT_RECORDED"
        raw = _canonical(report)
        pin = _hash(INCIDENT_DOMAIN + raw)
        db.execute("CREATE TABLE IF NOT EXISTS main." + TABLE +
            " (pin TEXT PRIMARY KEY NOT NULL, report BLOB NOT NULL"
            " CHECK(length(report) BETWEEN 1 AND 8192))")
        for action in ("UPDATE", "DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v296_no_" + action.lower()
                + " BEFORE " + action + " ON " + TABLE
                + " BEGIN SELECT RAISE(ABORT,'append only'); END")
        sql = "SELECT CASE WHEN length(report)<=8192 THEN report ELSE NULL END FROM main." + TABLE + " WHERE pin=?"
        row = db.execute(sql, (pin,)).fetchall()
        if row:
            if row != [(raw,)]:
                return report, "INCIDENT_CONFLICT"
            db.commit()
            return report, "ALREADY_RECORDED"
        if db.execute("SELECT count(*) FROM main." + TABLE).fetchone()[0] >= MAX_INCIDENTS:
            return report, "INCIDENT_CAPACITY"
        db.execute("INSERT INTO main." + TABLE + " VALUES(?,?)", (pin, raw))
        if db.execute(sql, (pin,)).fetchall() != [(raw,)]:
            return report, "INCIDENT_READBACK_DIVERGENCE"
        db.commit()
        return report, "RECORDED"
    except ERRORS:
        return report, "NOT_RECORDED"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
