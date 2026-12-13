"""v29.6 signed readiness bundle and local quarantine tests."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import test_visitcard_v295_governance_root as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v286_immutable_custody_handoff import create_handoff
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical
import visitcard_v296_constitutional_readiness as candidate


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.GovernanceRootTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.reviewers = self.f.f.f.f.new("review")
        self.db = self.f.f.f.f.db

    def params(self, private=None, **changes):
        private = self.reviewers if private is None else private
        with patch.object(prior.candidate, "inspect", side_effect=lambda **kw: kw):
            config = self.f.check(**changes)
        config.pop("db")
        raw, digest = create_handoff(config)
        keys = self.f.public(private)
        payload = candidate.subject(mundo=4444, citadel=22220,
            producer_id=config["producer_id"], registry_identity=config["registry_identity"],
            evidence_sha256=digest, reviewer_keys=keys)
        review = _canonical(sign(payload, private, candidate.DOMAIN))
        return dict(db=self.db, mundo=4444, citadel=22220, evidence_raw=raw,
            expected_evidence_sha256=digest, review_raw=review,
            expected_review_sha256=_hash(review), reviewer_keys=keys,
            expected_reviewer_roster_sha256=roster(keys))

    def test_real_full_chain_and_deny(self):
        self.f.advance()
        report = candidate.inspect(**self.params())
        self.assertEqual(report["technical_status"], "VERIFIED", report)
        self.assertEqual(report["authorization"], "DENY")
        self.assertFalse(report["execution_permitted"])
        self.assertEqual(len(report["blockers"]), 6)
        self.assertFalse(candidate.execution_permitted())

    def test_bad_evidence_pin_before_verifier(self):
        args = dict(self.params(), expected_evidence_sha256="f"*64)
        with patch.object(candidate, "verify_root") as upstream:
            self.assertEqual(candidate.inspect(**args)["reason"],
                             "READINESS_EVIDENCE_PIN_DIVERGENCE")
            upstream.assert_not_called()

    def test_signed_review_cannot_bypass_bad_root(self):
        report = candidate.inspect(**self.params(expected_root_sha256="f"*64))
        self.assertEqual(report["technical_status"], "QUARANTINED")
        self.assertEqual(report["reason"], "CONSTITUTION_ROOT_ANCHOR_DIVERGENCE")

    def test_scope_and_exact_types(self):
        args = self.params()
        for changes in (dict(mundo=1), dict(citadel=1), dict(mundo=True),
                        dict(citadel=22221)):
            self.assertEqual(candidate.inspect(**dict(args, **changes))["technical_status"],
                             "QUARANTINED")

    def test_review_pin_and_roster(self):
        args = self.params()
        self.assertEqual(candidate.inspect(**dict(args, expected_review_sha256="f"*64))["reason"],
                         "READINESS_REVIEW_PIN_DIVERGENCE")
        self.assertEqual(candidate.inspect(**dict(args, expected_reviewer_roster_sha256="f"*64))["reason"],
                         "READINESS_REVIEWER_ROSTER_DIVERGENCE")

    def test_historical_root_cannot_review(self):
        self.f.advance()
        self.assertEqual(candidate.inspect(**self.params(self.f.initial))["reason"],
                         "READINESS_REVIEWER_ROLE_REUSE")

    def test_producer_key_cannot_review(self):
        private = dict(self.reviewers)
        # Follow the fixture chain explicitly: the journal owns the producer key,
        # not the checkpoint fixture. This genesis key is already revoked.
        governance = self.f
        authority = governance.f
        emergency = authority.f
        succession = emergency.f
        publication = succession.f
        checkpoint = publication.f
        journal = checkpoint.f
        self.assertEqual(journal.public, journal.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        private[next(iter(private))] = journal.key
        self.assertEqual(candidate.inspect(**self.params(private))["reason"],
                         "READINESS_REVIEWER_ROLE_REUSE")

    def test_read_only_and_valid_not_recorded(self):
        args = self.params()
        report, status = candidate.assess_and_record(**args)
        self.assertEqual(report["technical_status"], "VERIFIED", report)
        self.assertEqual(status, "NOT_REQUIRED")
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_master WHERE name=?",
                         (candidate.TABLE,)).fetchone())
        self.assertFalse(self.db.in_transaction)

    def test_quarantine_receipt_idempotent(self):
        args = dict(self.params(), expected_evidence_sha256="f"*64)
        report, status = candidate.assess_and_record(**args)
        self.assertEqual(status, "RECORDED")
        self.assertEqual(candidate.assess_and_record(**args), (report, "ALREADY_RECORDED"))
        self.assertEqual(self.db.execute("SELECT count(*) FROM main."+candidate.TABLE).fetchone(), (1,))
        self.assertFalse(self.db.in_transaction)

    def test_incident_capacity_fail_closed(self):
        args = dict(self.params(), expected_evidence_sha256="f"*64)
        self.assertEqual(candidate.assess_and_record(**args)[1], "RECORDED")
        with patch.object(candidate, "MAX_INCIDENTS", 1):
            report, status = candidate.assess_and_record(**dict(args, expected_evidence_sha256="e"*64))
            self.assertEqual(status, "INCIDENT_CAPACITY")
            self.assertEqual(report["authorization"], "DENY")

    def test_caller_transaction_untouched(self):
        args = self.params()
        self.db.execute("BEGIN")
        self.assertEqual(candidate.assess_and_record(**args)[1], "NOT_RECORDED")
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()

    def test_unexpected_upstream_success_refused(self):
        with patch.object(candidate, "verify_root", return_value=(True, "OTHER_PASS")):
            report = candidate.inspect(**self.params())
            self.assertEqual(report["reason"], "UNEXPECTED_ROOT_VERIFIER_RESULT")
            self.assertEqual(report["authorization"], "DENY")
