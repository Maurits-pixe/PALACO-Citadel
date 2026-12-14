"""Durable signed audit history with real constitutional evidence."""
import unittest
from unittest.mock import patch
import test_visitcard_v311_governance_audit as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v312_governance_ledger as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class GovernanceLedgerTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.GovernanceAuditTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.private=helpers.pair("audit-ledger312")

    def record(self,a=None,count=0,head=candidate.ZERO):
        return candidate.record(**(self.f.params() if a is None else a),
                                expected_count=count,expected_head=head)

    def store(self):
        a=self.f.params()
        ok,status,head=self.record(a)
        self.assertEqual((ok,status),(True,candidate.RECORDED))
        return a,head

    def params(self,a,head,count=1,minimum=1,prefix=None,**changes):
        keys=public.public(self.private)
        p=candidate.subject(federation_id=a["config"]["ledger"]["federation_id"],
            count=count,head=head,minimum_count=minimum,
            trusted_prefix_head=head if prefix is None else prefix,
            reviewer_roster_pin=a["reviewer_roster_pin"],witness_keys=keys,
            latest_audit_pin=a["expected_audit_sha256"])
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.DOMAIN))
        return dict(a,expected_count=count,expected_head=head,minimum_count=minimum,
            trusted_prefix_head=head if prefix is None else prefix,witness_keys=keys,
            witness_roster_pin=roster(keys),checkpoint_raw=raw,expected_checkpoint_sha256=_hash(raw))

    def test_record_checkpoint_and_retry(self):
        a,head=self.store()
        self.assertEqual(candidate.inspect(**self.params(a,head)),(True,candidate.PASS))
        self.assertEqual(self.record(a,1,head),(True,candidate.ALREADY,head))
        self.assertFalse(candidate.execution_permitted())

    def test_append_historical_audit_after_succession(self):
        a,first=self.store()
        self.f.f.advance_after_emergency()
        self.f.f.rotate()
        b=self.f.params()
        ok,status,second=self.record(b,1,first)
        self.assertEqual((ok,status),(True,candidate.RECORDED))
        self.assertEqual(candidate.inspect(**self.params(b,second,count=2,prefix=first)),
                         (True,candidate.PASS))
        self.assertFalse(candidate.inspect(**self.params(a,first))[0])

    def test_wrong_previous_anchor(self):
        a,head=self.store()
        self.assertFalse(self.record(a,1,"f"*64)[0])

    def test_missing_blocker_refused(self):
        self.assertFalse(self.record(self.f.params(blockers=[]))[0])

    def test_signed_false_release_refused(self):
        self.assertFalse(self.record(self.f.params(production_ready=True))[0])

    def test_deleted_audit_detected(self):
        a,head=self.store()
        self.db.execute("DROP TRIGGER main.rio_v312_no_delete")
        self.db.execute("DELETE FROM main."+candidate.TABLE)
        self.db.commit()
        self.assertFalse(candidate.inspect(**self.params(a,head))[0])

    def test_tampered_manifest_refused(self):
        a,head=self.store()
        self.db.execute("DROP TRIGGER main.rio_v312_no_update")
        self.db.execute("UPDATE main."+candidate.TABLE+" SET manifest=x'00'")
        self.db.commit()
        self.assertFalse(candidate.inspect(**self.params(a,head))[0])

    def test_checkpoint_witness_cannot_be_reviewer(self):
        a,head=self.store()
        self.private=self.f.private
        self.assertFalse(candidate.inspect(**self.params(a,head))[0])

    def test_checkpoint_witness_cannot_be_historical_attestor(self):
        a,head=self.store()
        self.private=self.f.historical_attestor()
        self.assertFalse(candidate.inspect(**self.params(a,head))[0])

    def test_wrong_signed_checkpoint_refused(self):
        a,head=self.store()
        self.assertFalse(candidate.inspect(**self.params(a,head,production_ready=True))[0])

    def test_capacity_fail_closed(self):
        with patch.object(candidate,"MAX_REPORTS",0):
            self.assertFalse(self.record()[0])

    def test_caller_transaction_untouched(self):
        a=self.f.params()
        self.db.execute("BEGIN")
        self.assertFalse(self.record(a)[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()

    def test_readonly_audit(self):
        a,head=self.store()
        before=tuple(self.db.iterdump())
        self.assertEqual(candidate.inspect(**self.params(a,head)),(True,candidate.PASS))
        self.assertEqual(tuple(self.db.iterdump()),before)
