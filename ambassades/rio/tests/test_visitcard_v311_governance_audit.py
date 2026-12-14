"""Real complete governance evidence and independently signed readiness report."""
import unittest
from unittest.mock import patch
import test_visitcard_v310_authority_succession as prior
import test_visitcard_v308_recovery_succession as helpers
import visitcard_v310_authority_succession as authority
import visitcard_v311_governance_audit as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class GovernanceAuditTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.AuthoritySuccessionTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.private=prior.pair("audit311")

    def config(self):
        c=self.f.params()
        c.pop("db")
        return c

    def params(self,config=None,**changes):
        c=self.config() if config is None else config
        keys=helpers.public(self.private)
        p=candidate.prepare(db=self.db,config=c,reviewer_keys=keys,reviewer_roster_pin=roster(keys))
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.DOMAIN))
        return dict(db=self.db,config=c,reviewer_keys=keys,reviewer_roster_pin=roster(keys),
                    audit_raw=raw,expected_audit_sha256=_hash(raw))

    def test_exact_signed_report(self):
        a=self.params()
        self.assertEqual(candidate.inspect(**a),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())
        self.assertFalse(self.db.in_transaction)

    def test_full_emergency_and_authority_successions(self):
        self.f.advance_after_emergency()
        self.f.rotate()
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))

    def test_report_contains_unresolved_release_conditions(self):
        keys=helpers.public(self.private)
        p=candidate.prepare(db=self.db,config=self.config(),reviewer_keys=keys,
                            reviewer_roster_pin=roster(keys))
        self.assertEqual(tuple(p["blockers"]),candidate.BLOCKERS)
        self.assertIs(p["production_ready"],False)
        self.assertEqual((p["go13"],p["authorization"]),("HOLD","DENY"))
        self.assertEqual((p["archive_count"],p["rotation_count"]),(1,1))

    def test_signed_false_release_refused(self):
        self.assertFalse(candidate.inspect(**self.params(production_ready=True,
            go13="GO",authorization="ALLOW"))[0])

    def test_signed_missing_blocker_refused(self):
        self.assertFalse(candidate.inspect(**self.params(blockers=[]))[0])

    def test_signed_false_history_count_refused(self):
        self.assertFalse(candidate.inspect(**self.params(authority_count=7))[0])

    def test_wrong_report_pin(self):
        self.assertFalse(candidate.inspect(**dict(self.params(),expected_audit_sha256="f"*64))[0])

    def test_reviewer_cannot_be_governance(self):
        c=self.config()
        keys=helpers.public(self.f.gov)
        with self.assertRaises(ValueError):
            candidate.prepare(db=self.db,config=c,reviewer_keys=keys,reviewer_roster_pin=roster(keys))

    def historical_attestor(self):
        # v310 -> v309 -> v308 -> v307 -> v306 -> v305 -> v304 -> v303 -> v302.
        authority_fixture=self.f
        emergency=authority_fixture.f
        succession=emergency.f
        rotation_ledger=succession.f
        rotation=rotation_ledger.f
        custody_ledger=rotation.f
        encrypted=custody_ledger.f
        archive=encrypted.f
        attestation=archive.f
        return attestation.private

    def test_reviewer_cannot_be_historical_attestor(self):
        c=self.config()
        keys=helpers.public(self.historical_attestor())
        with self.assertRaises(ValueError):
            candidate.prepare(db=self.db,config=c,reviewer_keys=keys,reviewer_roster_pin=roster(keys))

    def test_governance_cannot_be_historical_attestor(self):
        self.f.gov=self.historical_attestor()
        c=self.config()
        self.assertEqual(authority.inspect(db=self.db,**c),(True,authority.PASS))
        keys=helpers.public(self.private)
        with self.assertRaises(ValueError):
            candidate.prepare(db=self.db,config=c,reviewer_keys=keys,reviewer_roster_pin=roster(keys))

    def test_stale_report_refused_after_extension(self):
        a=self.params()
        self.f.advance_after_emergency()
        self.f.rotate()
        a["config"]=self.config()
        self.assertFalse(candidate.inspect(**a)[0])

    def test_upstream_nonboolean_pass_refused(self):
        a=self.params()
        with patch.object(candidate,"verify_authority",return_value=(1,authority.PASS)):
            self.assertFalse(candidate.inspect(**a)[0])

    def test_caller_transaction_untouched(self):
        a=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**a)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**a),(True,candidate.PASS))
        self.db.rollback()

    def test_readonly_report_does_not_change_storage(self):
        before=tuple(self.db.iterdump())
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))
        self.assertEqual(tuple(self.db.iterdump()),before)
