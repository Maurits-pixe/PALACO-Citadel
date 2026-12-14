"""Constitutional cancellation preserves signed issuance and revokes both challenges."""
import unittest
from unittest.mock import patch
import test_visitcard_v317_challenge_ledger as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v317_challenge_ledger as legacy
import visitcard_v318_challenge_recovery as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class ChallengeRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.ChallengeLedgerTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.cancel=helpers.pair("cancel318")

    def args(self,count=0,head=candidate.ZERO):
        keys=public.public(self.cancel)
        return dict(self.f.args(count,head),cancellation_keys=keys,cancellation_roster_pin=roster(keys))

    def issue(self,count=0,head=candidate.ZERO,**changes):
        a=self.args(count,head)
        p=candidate.prepare(**a)
        p.update(changes)
        raw=_canonical(sign(p,self.f.private,candidate.DOMAIN))
        result=candidate.record(**a,kind="ISSUE",raw=raw,expected_sha256=_hash(raw))
        self.assertEqual(result[:2],(True,candidate.ISSUED))
        return raw,result[2],p

    def cancellation(self,head,count=1,reason="NETWORK_INTERRUPTED",**changes):
        p=candidate.prepare_cancellation(**self.args(count,head),reason=reason)
        p.update(changes)
        raw=_canonical(dict(issuer=sign(p,self.f.private,candidate.CANCEL_ISSUER),
            cancellation=sign(p,self.cancel,candidate.CANCEL_WITNESS)))
        return raw,candidate.record(**self.args(count,head),kind="CANCEL",raw=raw,
                                    expected_sha256=_hash(raw))

    def collect(self,count,head):
        with patch.object(candidate,"_transport",side_effect=lambda r,p,c,d:self.f.f.f.response(r,p,c)):
            return candidate.collect(**self.args(count,head))

    def audit(self,head,count,prefix,cancelled,**changes):
        a=self.args(count,head)
        wk=public.public(self.f.witness)
        p=candidate.checkpoint_subject(federation_id=self.f.f.f.a["config"]["source"]["config"]["ledger"]["federation_id"],
            count=count,head=head,minimum_count=1,trusted_prefix_head=prefix,
            publication_head=self.f.f.f.head,issuer_roster_pin=a["issuer_roster_pin"],
            witness_keys=wk,pending=count%2==1,cancellation_roster_pin=a["cancellation_roster_pin"],
            cancelled_count=cancelled)
        p.update(changes)
        raw=_canonical(sign(p,self.f.witness,candidate.CHECKPOINT))
        return dict(a,minimum_count=1,trusted_prefix_head=prefix,witness_keys=wk,
            witness_roster_pin=roster(wk),checkpoint_raw=raw,expected_checkpoint_sha256=_hash(raw))

    def test_cancel_reissue_consume(self):
        _,first,p=self.issue()
        _,result=self.cancellation(first)
        self.assertEqual(result[:2],(True,candidate.CANCELLED))
        _,third,new=self.issue(2,result[2])
        self.assertFalse(set(p["challenges"].values())&set(new["challenges"].values()))
        raw,pin=self.collect(3,third)
        ok,status,end=candidate.record(**self.args(3,third),kind="CONSUME",raw=raw,expected_sha256=pin)
        self.assertEqual((ok,status),(True,candidate.CONSUMED))
        self.assertEqual(candidate.inspect(**self.audit(end,4,first,1)),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_legacy_issue_can_cancel(self):
        _,first=self.f.store_issue()
        _,result=self.cancellation(first)
        self.assertEqual(result[:2],(True,candidate.CANCELLED))

    def test_cancelled_response_cannot_consume(self):
        _,first,_=self.issue()
        raw,pin=self.collect(1,first)
        _,result=self.cancellation(first)
        _,third,_=self.issue(2,result[2])
        self.assertFalse(candidate.record(**self.args(3,third),kind="CONSUME",
            raw=raw,expected_sha256=pin)[0])

    def test_cancelled_challenges_cannot_reissue(self):
        _,first,p=self.issue()
        _,result=self.cancellation(first)
        with patch.object(candidate.secrets,"token_hex",side_effect=list(p["challenges"].values())):
            with self.assertRaises(ValueError):
                candidate.prepare(**self.args(2,result[2]))

    def test_exact_cancellation_retry(self):
        _,first,_=self.issue()
        raw,result=self.cancellation(first)
        self.assertEqual(candidate.record(**self.args(2,result[2]),kind="CANCEL",raw=raw,
            expected_sha256=_hash(raw)),(True,candidate.ALREADY,result[2]))

    def test_no_pending_no_network(self):
        _,first,_=self.issue()
        _,result=self.cancellation(first)
        with patch.object(candidate,"_transport") as worker:
            with self.assertRaises(ValueError):
                candidate.collect(**self.args(2,result[2]))
            worker.assert_not_called()

    def test_wrong_issue_pin(self):
        _,first,_=self.issue()
        _,result=self.cancellation(first,issue_sha256="f"*64)
        self.assertFalse(result[0])

    def test_wrong_observed_head(self):
        _,first,_=self.issue()
        _,result=self.cancellation(first,observed_head_sha256="f"*64)
        self.assertFalse(result[0])

    def test_false_publication_advance(self):
        _,first,_=self.issue()
        with self.assertRaises(ValueError):
            candidate.prepare_cancellation(**self.args(1,first),reason="PUBLICATION_ADVANCED")

    def test_independent_cancellation_signature_required(self):
        _,first,_=self.issue()
        p=candidate.prepare_cancellation(**self.args(1,first),reason="OPERATOR_ABORT")
        raw=_canonical(dict(issuer=sign(p,self.f.private,candidate.CANCEL_ISSUER),
                           cancellation=sign(p,self.f.private,candidate.CANCEL_WITNESS)))
        self.assertFalse(candidate.record(**self.args(1,first),kind="CANCEL",raw=raw,
            expected_sha256=_hash(raw))[0])

    def test_cancellation_pair_cannot_be_issuer(self):
        self.cancel=self.f.private
        with self.assertRaises(ValueError):
            candidate.prepare(**self.args())

    def test_false_checkpoint_counts(self):
        _,first,_=self.issue()
        _,result=self.cancellation(first)
        self.assertFalse(candidate.inspect(**self.audit(result[2],2,first,1,consumed_count=1))[0])

    def test_deleted_cancellation_detected(self):
        _,first,_=self.issue()
        _,result=self.cancellation(first)
        a=self.audit(result[2],2,first,1)
        self.db.execute("DROP TRIGGER main.rio_v317_no_delete")
        self.db.execute("DELETE FROM main."+candidate.TABLE+" WHERE seq=2")
        self.db.commit()
        self.assertFalse(candidate.inspect(**a)[0])

    def test_caller_transaction_untouched(self):
        a=self.args()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.record(**a,kind="CANCEL",raw=b"{}",expected_sha256=_hash(b"{}"))[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()

    def test_legacy_reader_refuses_cancelled_history(self):
        _,first,_=self.issue()
        _,result=self.cancellation(first)
        with self.assertRaises(ValueError):
            legacy.prepare(**self.f.args(2,result[2]))
