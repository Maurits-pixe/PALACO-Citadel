"""Signed durable issuance, exact challenge consumption, bounded subprocess."""
import subprocess
import time
import unittest
from unittest.mock import patch
import test_visitcard_v316_retrieval_ledger as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v317_challenge_ledger as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class ChallengeLedgerTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.RetrievalLedgerTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.private=helpers.pair("issuer317")
        self.witness=helpers.pair("challenge-checkpoint317")

    def args(self,count=0,head=candidate.ZERO):
        keys=public.public(self.private)
        return dict(db=self.db,config=self.f.config,issuer_keys=keys,
            issuer_roster_pin=roster(keys),expected_count=count,expected_head=head)

    def issue(self,**changes):
        a=self.args()
        p=candidate.prepare(**a)
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.DOMAIN))
        result=candidate.record(**a,kind="ISSUE",raw=raw,expected_sha256=_hash(raw))
        return raw,result

    def store_issue(self):
        raw,result=self.issue()
        self.assertEqual(result[:2],(True,candidate.ISSUED))
        return raw,result[2]

    def collect(self,head):
        with patch.object(candidate,"_transport",side_effect=lambda r,p,c,d:self.f.f.response(r,p,c)):
            return candidate.collect(**self.args(1,head))

    def consume(self,head):
        raw,pin=self.collect(head)
        result=candidate.record(**self.args(1,head),kind="CONSUME",raw=raw,expected_sha256=pin)
        self.assertEqual(result[:2],(True,candidate.CONSUMED))
        return raw,pin,result[2]

    def audit(self,head,count,prefix,**changes):
        a=self.args(count,head)
        wk=public.public(self.witness)
        p=candidate.checkpoint_subject(federation_id=self.f.f.a["config"]["source"]["config"]["ledger"]["federation_id"],
            count=count,head=head,minimum_count=1,trusted_prefix_head=prefix,
            publication_head=self.f.f.head,issuer_roster_pin=a["issuer_roster_pin"],
            witness_keys=wk,pending=count%2==1)
        p.update(changes)
        raw=_canonical(sign(p,self.witness,candidate.CHECKPOINT))
        return dict(a,minimum_count=1,trusted_prefix_head=prefix,witness_keys=wk,
            witness_roster_pin=roster(wk),checkpoint_raw=raw,expected_checkpoint_sha256=_hash(raw))

    def test_issue_collect_consume_and_checkpoint(self):
        _,first=self.store_issue()
        _,_,head=self.consume(first)
        self.assertEqual(candidate.inspect(**self.audit(head,2,first)),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_pending_checkpoint(self):
        _,head=self.store_issue()
        self.assertEqual(candidate.inspect(**self.audit(head,1,head)),(True,candidate.PASS))

    def test_no_issue_no_network(self):
        with patch.object(candidate,"_transport") as fetch:
            with self.assertRaises(ValueError):
                candidate.collect(**self.args())
            fetch.assert_not_called()

    def test_exact_issue_retry(self):
        raw,head=self.store_issue()
        self.assertEqual(candidate.record(**self.args(1,head),kind="ISSUE",raw=raw,
            expected_sha256=_hash(raw)),(True,candidate.ALREADY,head))

    def test_exact_consumption_retry(self):
        _,first=self.store_issue()
        raw,pin,head=self.consume(first)
        self.assertEqual(candidate.record(**self.args(2,head),kind="CONSUME",raw=raw,
            expected_sha256=pin),(True,candidate.ALREADY,head))
        with patch.object(candidate,"_transport") as fetch:
            with self.assertRaises(ValueError):
                candidate.collect(**self.args(2,head))
            fetch.assert_not_called()

    def test_unissued_signed_proof_refused(self):
        _,head=self.store_issue()
        raw,pin=self.f.collect()
        self.assertFalse(candidate.record(**self.args(1,head),kind="CONSUME",
            raw=raw,expected_sha256=pin)[0])

    def test_wrong_signed_issue_scope(self):
        _,result=self.issue(publication_head_sha256="f"*64)
        self.assertFalse(result[0])

    def test_pending_issue_cannot_be_replaced(self):
        _,head=self.store_issue()
        with self.assertRaises(ValueError):
            candidate.prepare(**self.args(1,head))

    def test_issuer_cannot_be_archive(self):
        self.private=self.f.f.private
        with self.assertRaises(ValueError):
            candidate.prepare(**self.args())

    def test_checkpoint_cannot_be_issuer(self):
        _,head=self.store_issue()
        self.witness=self.private
        self.assertFalse(candidate.inspect(**self.audit(head,1,head))[0])

    def test_deleted_issuance_detected(self):
        _,head=self.store_issue()
        a=self.audit(head,1,head)
        self.db.execute("DROP TRIGGER main.rio_v317_no_delete")
        self.db.execute("DELETE FROM main."+candidate.TABLE)
        self.db.commit()
        self.assertFalse(candidate.inspect(**a)[0])

    def test_worker_timeout_is_refused(self):
        route=next(iter(self.f.config["routes"].values()))
        with patch.object(candidate.subprocess,"run",side_effect=subprocess.TimeoutExpired("worker",1)) as run:
            with self.assertRaises(TimeoutError):
                candidate._transport(route,"a"*64,"b"*64,time.monotonic()+10)
            self.assertTrue(run.call_args.kwargs["check"])
            self.assertGreater(run.call_args.kwargs["timeout"],0)

    def test_expired_deadline_no_worker(self):
        route=next(iter(self.f.config["routes"].values()))
        with patch.object(candidate.subprocess,"run") as run:
            with self.assertRaises(TimeoutError):
                candidate._transport(route,"a"*64,"b"*64,time.monotonic()-1)
            run.assert_not_called()

    def test_timeout_keeps_pending_issue(self):
        _,head=self.store_issue()
        with patch.object(candidate,"_transport",side_effect=TimeoutError("expired")):
            with self.assertRaises(TimeoutError):
                candidate.collect(**self.args(1,head))
        self.assertEqual(candidate.inspect(**self.audit(head,1,head)),(True,candidate.PASS))

    def test_caller_transaction_untouched(self):
        a=self.args()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.record(**a,kind="ISSUE",raw=b"{}",expected_sha256=_hash(b"{}"))[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
