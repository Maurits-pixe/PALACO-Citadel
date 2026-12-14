"""Durable retrieval proof tests using real signed local publication history."""
import unittest
from unittest.mock import patch
import test_visitcard_v315_receipt_retrieval as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v316_retrieval_ledger as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class RetrievalLedgerTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.ReceiptRetrievalTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.private=helpers.pair("custody-checkpoint316")
        self.config=self.f.params()
        self.config.pop("db")

    def collect(self):
        with patch.object(candidate,"_fetch",side_effect=self.f.response):
            return candidate.collect(db=self.db,**self.config)

    def store(self):
        raw,pin=self.collect()
        ok,status,head=candidate.record(db=self.db,config=self.config,proof_raw=raw,
            expected_proof_sha256=pin,expected_count=0,expected_head=candidate.ZERO)
        self.assertEqual((ok,status),(True,candidate.RECORDED))
        return raw,pin,head

    def params(self,pin,head,**changes):
        keys=public.public(self.private)
        p=candidate.subject(federation_id=self.f.a["config"]["source"]["config"]["ledger"]["federation_id"],
            count=1,head=head,minimum_count=1,trusted_prefix_head=head,latest_proof_pin=pin,
            publication_head=self.f.head,routes_pin=self.config["expected_routes_sha256"],
            archive_roster_pin=self.config["archive_roster_pin"],witness_keys=keys)
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.DOMAIN))
        return dict(db=self.db,config=self.config,expected_count=1,expected_head=head,
            minimum_count=1,trusted_prefix_head=head,expected_latest_proof_sha256=pin,
            witness_keys=keys,witness_roster_pin=roster(keys),checkpoint_raw=raw,
            expected_checkpoint_sha256=_hash(raw))

    def test_record_and_readonly_checkpoint(self):
        raw,pin,head=self.store()
        with patch.object(candidate,"_fetch") as fetch:
            self.assertEqual(candidate.inspect(**self.params(pin,head)),(True,candidate.PASS))
            fetch.assert_not_called()
        self.assertFalse(candidate.execution_permitted())

    def test_exact_retry(self):
        raw,pin,head=self.store()
        self.assertEqual(candidate.record(db=self.db,config=self.config,proof_raw=raw,
            expected_proof_sha256=pin,expected_count=1,expected_head=head),
            (True,candidate.ALREADY,head))

    def test_second_proof_for_same_publication_refused(self):
        _,_,head=self.store()
        raw,pin=self.collect()
        self.assertFalse(candidate.record(db=self.db,config=self.config,proof_raw=raw,
            expected_proof_sha256=pin,expected_count=1,expected_head=head)[0])

    def test_wrong_expected_head(self):
        raw,pin=self.collect()
        self.assertFalse(candidate.record(db=self.db,config=self.config,proof_raw=raw,
            expected_proof_sha256=pin,expected_count=0,expected_head="f"*64)[0])

    def test_tampered_proof_refused(self):
        raw,pin=self.collect()
        self.assertFalse(candidate.record(db=self.db,config=self.config,proof_raw=raw+b"x",
            expected_proof_sha256=pin,expected_count=0,expected_head=candidate.ZERO)[0])

    def test_missing_proof_detected(self):
        _,pin,head=self.store()
        self.db.execute("DROP TRIGGER main.rio_v316_no_delete")
        self.db.execute("DELETE FROM main."+candidate.TABLE)
        self.db.commit()
        self.assertFalse(candidate.inspect(**self.params(pin,head))[0])

    def test_wrong_signed_checkpoint(self):
        _,pin,head=self.store()
        self.assertFalse(candidate.inspect(**self.params(pin,head,authorization="ALLOW"))[0])

    def test_checkpoint_cannot_reuse_archive(self):
        _,pin,head=self.store()
        self.private=self.f.private
        self.assertFalse(candidate.inspect(**self.params(pin,head))[0])

    def test_wrong_route_pin_before_network(self):
        with patch.object(candidate,"_fetch") as fetch:
            with self.assertRaises(ValueError):
                candidate.collect(db=self.db,**dict(self.config,expected_routes_sha256="f"*64))
            fetch.assert_not_called()

    def test_acceptance_deadline(self):
        with patch.object(candidate,"_fetch",side_effect=self.f.response) as fetch, \
                patch.object(candidate.time,"monotonic",side_effect=[0,0,16]):
            with self.assertRaises(TimeoutError):
                candidate.collect(db=self.db,**self.config)
            self.assertEqual(fetch.call_count,1)

    def test_duplicate_challenges_refused(self):
        with patch.object(candidate,"_fetch",side_effect=self.f.response), \
                patch.object(candidate.secrets,"token_hex",return_value="a"*64):
            with self.assertRaises(ValueError):
                candidate.collect(db=self.db,**self.config)

    def test_caller_transaction_untouched(self):
        raw,pin=self.collect()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.record(db=self.db,config=self.config,proof_raw=raw,
            expected_proof_sha256=pin,expected_count=0,expected_head=candidate.ZERO)[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()

    def test_local_publication_disappearance(self):
        _,pin,head=self.store()
        self.db.execute("DROP TRIGGER main.rio_v314_no_delete")
        self.db.execute("DELETE FROM main.rio_v314_evidence_publications")
        self.db.commit()
        self.assertFalse(candidate.inspect(**self.params(pin,head))[0])

    def test_capacity_fail_closed(self):
        raw,pin=self.collect()
        with patch.object(candidate,"MAX_RECORDS",0):
            self.assertFalse(candidate.record(db=self.db,config=self.config,proof_raw=raw,
                expected_proof_sha256=pin,expected_count=0,expected_head=candidate.ZERO)[0])
