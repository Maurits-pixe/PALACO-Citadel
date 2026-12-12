"""Independent publication evidence in the complete local admission transaction."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
from visitcard_v74_trusted_time import _digest

class PublicationAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_authentic_independent_publication_at_three_fences(self):
        with patch.object(admission,"verify_succession_publication",
                wraps=admission.verify_succession_publication) as verify:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verify.call_count,3)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.f.db.in_transaction)

    def test_missing_publication(self):
        self.assertEqual(self.f.verify(succession_publication_config=None),
            (False,"SUCCESSION_PUBLICATION_REQUIRED"))
        self.f.unchanged()

    def test_authentic_source_key_reuse(self):
        base=self.f.f
        base.publication_private["qpub-a"]=base.private["source-a"]
        base.publication_keys["qpub-a"]=base.keys["source-a"]
        self.f.build()
        self.assertEqual(self.f.verify(),(False,"SUCCESSION_PUBLICATION_WITNESS_REUSE"))
        self.f.unchanged()

    def test_forged_receipt_with_recomputed_pin(self):
        cfg=copy.deepcopy(self.f.pub_config)
        sig=cfg["receipts"][-1]["signatures"]
        sig["qpub-a"]=sig["qpub-b"]
        cfg["expected_receipts_sha256"]=_digest(cfg["receipts"])
        self.assertFalse(self.f.verify(succession_publication_config=cfg)[0])
        self.f.unchanged()

    def test_publication_mutation_during_replay(self):
        def replay(**kwargs):
            self.f.pub_config["expected_receipts_sha256"]="0"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()

    def test_publication_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.f.pub_config["receipts"].pop()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()

    def test_wrong_publication_history_pin(self):
        self.f.pub_config["expected_previous_receipts_sha256"]="0"*64
        self.assertEqual(self.f.verify(),
            (False,"SUCCESSION_PUBLICATION_HISTORY_PIN_DIVERGENCE"))
        self.f.unchanged()

    def test_missing_publication_generation(self):
        self.f.pub_config["receipts"].pop()
        self.f.pub_config["expected_receipts_sha256"]=_digest(self.f.pub_config["receipts"])
        self.assertEqual(self.f.verify(),
            (False,"SUCCESSION_PUBLICATION_HISTORY_INVALID"))
        self.f.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
