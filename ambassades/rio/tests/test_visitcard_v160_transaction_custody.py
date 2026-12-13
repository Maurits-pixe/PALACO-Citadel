import unittest
from unittest.mock import patch
import test_visitcard_v152_source_admission as fixture
import visitcard_v151_source_admission as admission

class TransactionCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SourceAdmissionTests("test_authentic_source_admission")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.args=self.f.r.f.f.base.f.args
        self.highwater=self.f.r.f.f.f.highwater
        self.publication=self.f.r.f.f.admission

    def reject_mutation(self,mutate):
        def replay(**kwargs):
            mutate()
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()

    def test_receipt_mutation(self):
        self.reject_mutation(lambda:self.args["receipt"].update(unexpected=True))

    def test_receipt_witness_mutation(self):
        self.reject_mutation(lambda:self.args["receipt_keys"].update(unexpected=b"x"*32))

    def test_highwater_pin_mutation(self):
        self.reject_mutation(lambda:self.highwater.update(pinned_checkpoint_sha256="0"*64))

    def test_highwater_history_mutation(self):
        self.reject_mutation(lambda:self.highwater["history"].append({"unexpected":True}))

    def test_highwater_witness_mutation(self):
        self.reject_mutation(lambda:self.highwater["witness_keys"].update(unexpected=b"x"*32))

    def test_publication_anchor_mutation(self):
        self.reject_mutation(lambda:self.publication.update(pinned_conflict_sha256="0"*64))

    def test_publication_witness_mutation(self):
        self.reject_mutation(lambda:self.publication["ack_keys"].update(unexpected=b"x"*32))

    def test_publication_checkpoint_mutation(self):
        self.reject_mutation(lambda:self.publication["checkpoint_pins"].append("0"*64))

    def test_receipt_working_copy_detached(self):
        real=admission.verify_generation_receipt
        def checked(**kwargs):
            self.assertIsNot(kwargs["receipt"],self.args["receipt"])
            self.assertIsNot(kwargs["witness_keys"],self.args["receipt_keys"])
            return real(**kwargs)
        with patch.object(admission,"verify_generation_receipt",side_effect=checked):
            self.assertTrue(self.f.verify()[0])

    def test_publication_working_copy_detached(self):
        real=admission.verify_admission_in_transaction
        def checked(**kwargs):
            self.assertIsNot(kwargs["highwater"],self.highwater)
            self.assertIsNot(kwargs["admission"],self.publication)
            self.assertIsNot(kwargs["admission"]["ack_keys"],self.publication["ack_keys"])
            return real(**kwargs)
        with patch.object(admission,"verify_admission_in_transaction",side_effect=checked):
            self.assertTrue(self.f.verify()[0])

    def test_mutation_after_enqueue_rolls_back(self):
        real=admission.enqueue_in_transaction
        def changed(*args,**kwargs):
            result=real(*args,**kwargs)
            self.args["receipt"].update(unexpected=True)
            return result
        with patch.object(admission,"enqueue_in_transaction",side_effect=changed):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()
