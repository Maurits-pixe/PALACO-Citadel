"""Federated membership and quarantine-set anchoring with real test signatures."""
import unittest
import test_visitcard_v296_constitutional_readiness as prior
import visitcard_v296_constitutional_readiness as readiness
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v286_immutable_custody_handoff import _decode
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical
import visitcard_v297_federated_quarantine as candidate


class FederatedQuarantineTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.ReadinessTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db = self.f.db
        self.federation = self.f.f.f.f.f.new("fed")

    def record(self, digest="f"*64):
        args = dict(self.f.params(), expected_evidence_sha256=digest)
        self.assertEqual(readiness.assess_and_record(**args)[1], "RECORDED")

    def pins(self):
        self.db.execute("BEGIN")
        try:
            return candidate._local_pins(self.db, 4444, 22220)
        finally:
            self.db.rollback()

    def params(self, private=None, previous=(), membership_changes=None,
               checkpoint_changes=None, **changes):
        private = self.federation if private is None else private
        keys = self.f.f.public(private)
        args = self.f.params(**changes)
        config = _decode(args["evidence_raw"])
        membership = candidate.membership_subject(mundo=args["mundo"], citadel=args["citadel"],
            producer_id=config["producer_id"], registry_identity=config["registry_identity"],
            governance_roster_pin=config["governance_roster_pin"],
            reviewer_roster_pin=args["expected_reviewer_roster_sha256"], federation_keys=keys)
        membership.update(membership_changes or {})
        raw = _canonical(sign(membership, private, candidate.MEMBERSHIP_DOMAIN))
        digest = _hash(raw)
        checkpoint = candidate.checkpoint_subject(membership_pin=digest, pins=self.pins(),
            previous_pins=previous, federation_keys=keys)
        checkpoint.update(checkpoint_changes or {})
        cp = _canonical(sign(checkpoint, private, candidate.CHECKPOINT_DOMAIN))
        return dict(args, federation_keys=keys, expected_federation_roster_sha256=roster(keys),
            membership_raw=raw, expected_membership_sha256=digest, checkpoint_raw=cp,
            expected_checkpoint_sha256=_hash(cp), previous_pins=previous,
            expected_previous_set_sha256=candidate.set_pin(previous))

    def test_empty_ledger_and_full_chain(self):
        self.assertEqual(candidate.inspect(**self.params()), (True, candidate.PASS))
        self.assertFalse(candidate.execution_permitted())
        self.assertFalse(self.db.in_transaction)

    def test_anchored_set_extension(self):
        self.record()
        previous = self.pins()
        self.record("e"*64)
        self.assertEqual(candidate.inspect(**self.params(previous=previous)), (True, candidate.PASS))

    def test_missing_anchored_incident_refused(self):
        self.record()
        args = self.params(previous=self.pins())
        self.db.execute("DROP TRIGGER main.rio_v296_no_delete")
        self.db.execute("DELETE FROM main."+readiness.TABLE)
        self.db.commit()
        self.assertEqual(candidate.inspect(**args), (False, "QUARANTINE_SET_ROLLBACK"))

    def test_extra_unpublished_incident_refused(self):
        args = self.params()
        self.record()
        self.assertFalse(candidate.inspect(**args)[0])

    def test_signed_false_membership(self):
        for changed in (dict(mundo=1), dict(citadel=1),
                        dict(producer_id="f"*64), dict(registry_identity="e"*64),
                        dict(governance_roster_sha256="d"*64)):
            self.assertFalse(candidate.inspect(**self.params(membership_changes=changed))[0])

    def test_signed_false_checkpoint(self):
        self.record()
        self.assertFalse(candidate.inspect(**self.params(
            checkpoint_changes=dict(set_sha256="f"*64)))[0])

    def test_federation_cannot_review_own_evidence(self):
        self.assertEqual(candidate.inspect(**self.params(private=self.f.reviewers)),
                         (False, "FEDERATION_WITNESS_ROLE_REUSE"))

    def test_wrong_external_pins(self):
        args = self.params()
        for field in ("expected_membership_sha256", "expected_checkpoint_sha256",
                      "expected_federation_roster_sha256", "expected_previous_set_sha256"):
            self.assertFalse(candidate.inspect(**dict(args, **{field:"f"*64}))[0])

    def test_foreign_tenant_record_refused(self):
        self.record()
        args = self.params()
        report = readiness._report(1, 1, "e"*64, None, None, "TEST_FAILURE")
        raw = _canonical(report)
        self.db.execute("INSERT INTO main."+readiness.TABLE+" VALUES(?,?)",
                        (_hash(readiness.INCIDENT_DOMAIN+raw), raw))
        self.db.commit()
        self.assertFalse(candidate.inspect(**args)[0])

    def test_bad_upstream_evidence_quarantined(self):
        args = self.params(expected_root_sha256="f"*64)
        self.assertEqual(candidate.inspect(**args), (False, "FEDERATION_READINESS_QUARANTINED"))

    def test_invalid_prior_set_order(self):
        self.record()
        args = self.params()
        pin = self.pins()[0]
        self.assertFalse(candidate.inspect(**dict(args, previous_pins=(pin,pin)))[0])

    def test_caller_transaction_and_no_writes(self):
        args = self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**args)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**args), (True, candidate.PASS))
        self.db.rollback()
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_master WHERE name=?",
                                         (readiness.TABLE,)).fetchone())
