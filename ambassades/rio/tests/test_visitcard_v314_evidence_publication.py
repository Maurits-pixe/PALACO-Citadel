"""Durable publication claims, original signed evidence and audit history."""
import unittest
from unittest.mock import patch
import test_visitcard_v313_blocker_evidence as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v314_evidence_publication as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class EvidencePublicationTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.BlockerEvidenceTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.private=helpers.pair("publication314")

    def config(self):
        a=self.f.params()
        a.pop("db")
        return a

    def params(self,c=None,count=0,head=candidate.ZERO,**changes):
        c=self.config() if c is None else c
        keys=public.public(self.private)
        source=c["source"]
        p=candidate.receipt_subject(federation_id=source["config"]["ledger"]["federation_id"],
            sequence=count+1,previous_head=head,bundle_pin=_hash(candidate.bundle(c)),
            source_audit_pin=source["expected_audit_sha256"],source_head=source["expected_head"],
            evidence_set_pin=c["expected_set_sha256"],publisher_keys=keys)
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.DOMAIN))
        return dict(db=self.db,config=c,publisher_keys=keys,publisher_roster_pin=roster(keys),
            receipt_raw=raw,expected_receipt_sha256=_hash(raw),expected_count=count,expected_head=head)

    def store(self):
        a=self.params()
        ok,status,head=candidate.record(**a)
        self.assertEqual((ok,status),(True,candidate.RECORDED))
        return a,head

    def audit(self,a,head,count=1,prefix=None):
        return dict(db=self.db,config=a["config"],publisher_keys=a["publisher_keys"],
            publisher_roster_pin=a["publisher_roster_pin"],expected_count=count,
            expected_head=head,minimum_count=1,trusted_prefix_head=head if prefix is None else prefix,
            expected_latest_receipt_sha256=a["expected_receipt_sha256"])

    def test_record_replay_and_retry(self):
        a,head=self.store()
        self.assertEqual(candidate.inspect(**self.audit(a,head)),(True,candidate.PASS))
        self.assertEqual(candidate.record(**dict(a,expected_count=1,expected_head=head)),
                         (True,candidate.ALREADY,head))
        self.assertFalse(candidate.execution_permitted())

    def test_later_source_audit_preserves_history(self):
        a,first=self.store()
        original=self.f.source
        self.f.f.f.f.advance_after_emergency()
        self.f.f.f.f.rotate()
        new=self.f.f.f.params()
        ok,status,audit_head=self.f.f.record(new,1,original["expected_head"])
        self.assertEqual((ok,status),(True,"GOVERNANCE_AUDIT_RECORDED_HOLD"))
        self.f.source=self.f.f.params(new,audit_head,count=2,prefix=original["expected_head"])
        self.f.source.pop("db")
        b=self.params(count=1,head=first)
        ok,status,second=candidate.record(**b)
        self.assertEqual((ok,status),(True,candidate.RECORDED))
        self.assertEqual(candidate.inspect(**self.audit(b,second,count=2,prefix=first)),
                         (True,candidate.PASS))

    def test_conflicting_second_set_same_audit(self):
        a,head=self.store()
        c=self.f.params(blockers=())
        c.pop("db")
        self.assertFalse(candidate.record(**self.params(c,1,head))[0])

    def test_signed_false_receipt(self):
        self.assertFalse(candidate.record(**self.params(disposition="PUBLISHED_AND_RELEASED"))[0])

    def test_receipt_wrong_bundle(self):
        self.assertFalse(candidate.record(**self.params(bundle_sha256="f"*64))[0])

    def test_publisher_cannot_be_attestor(self):
        self.private=self.f.attestors
        self.assertFalse(candidate.record(**self.params())[0])

    def test_publisher_cannot_be_historical_attestor(self):
        self.private=self.f.f.f.historical_attestor()
        self.assertFalse(candidate.record(**self.params())[0])

    def test_wrong_external_head(self):
        a,head=self.store()
        self.assertFalse(candidate.inspect(**self.audit(a,"f"*64))[0])

    def test_deleted_publication_detected(self):
        a,head=self.store()
        self.db.execute("DROP TRIGGER main.rio_v314_no_delete")
        self.db.execute("DELETE FROM main."+candidate.TABLE)
        self.db.commit()
        self.assertFalse(candidate.inspect(**self.audit(a,head))[0])

    def test_tampered_receipt_detected(self):
        a,head=self.store()
        self.db.execute("DROP TRIGGER main.rio_v314_no_update")
        self.db.execute("UPDATE main."+candidate.TABLE+" SET receipt=x'00'")
        self.db.commit()
        self.assertFalse(candidate.inspect(**self.audit(a,head))[0])

    def test_no_opaque_evidence_body_persisted(self):
        a,head=self.store()
        raw=self.db.execute("SELECT bundle FROM main."+candidate.TABLE).fetchone()[0]
        for item in a["config"]["evidence"].values():
            self.assertNotIn(item[0],raw)

    def test_capacity_fail_closed(self):
        a=self.params()
        with patch.object(candidate,"MAX_RECORDS",0):
            self.assertFalse(candidate.record(**a)[0])

    def test_caller_transaction_untouched(self):
        a=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.record(**a)[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
