"""Independent checkpoint publication at the atomic admission boundary."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v204_external_custody_registry as registry
import visitcard_v220_checkpoint_publication as publication
from visitcard_v74_trusted_time import _digest

class CheckpointPublicationAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.cfg=self.f.f.checkpoint_publication_config
        self.db=self.f.db

    def unchanged(self):
        self.f.unchanged()
        self.assertTrue(registry.inspect(db=self.db,identity=self.f.s.identity,
            **self.f.registry_config)[0])

    def test_authentic_three_generation_publication_at_three_fences(self):
        with patch.object(admission,"verify_checkpoint_publication",
                wraps=admission.verify_checkpoint_publication) as verifier:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verifier.call_count,3)
            for call in verifier.call_args_list:
                self.assertEqual(len(call.kwargs["receipts"]),3)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def test_missing_publication_configuration(self):
        self.assertEqual(self.f.verify(checkpoint_publication_config=None),
            (False,"CHECKPOINT_PUBLICATION_REQUIRED"))
        self.unchanged()

    def test_truncated_publication_chain(self):
        cfg=dict(self.cfg,receipts=self.cfg["receipts"][:-1])
        self.assertEqual(self.f.verify(checkpoint_publication_config=cfg),
            (False,"CHECKPOINT_PUBLICATION_CHAIN_INVALID"))
        self.unchanged()

    def test_publication_minimum_count(self):
        cfg=dict(self.cfg,minimum_count=4)
        self.assertEqual(self.f.verify(checkpoint_publication_config=cfg),
            (False,"CHECKPOINT_PUBLICATION_ROLLBACK"))
        self.unchanged()

    def test_wrong_trusted_receipt(self):
        cfg=dict(self.cfg,trusted_receipt_sha256="f"*64)
        self.assertEqual(self.f.verify(checkpoint_publication_config=cfg),
            (False,"CHECKPOINT_PUBLICATION_TRUSTED_PREFIX_DIVERGENCE"))
        self.unchanged()

    def test_forged_historical_publication_signature(self):
        cfg=copy.deepcopy(self.cfg)
        sig=cfg["receipts"][0]["signatures"]
        a,b=list(sig)
        sig[a]=sig[b]
        cfg["expected_receipts_sha256"]=_digest(cfg["receipts"])
        self.assertEqual(self.f.verify(checkpoint_publication_config=cfg),
            (False,"INVALID_CHECKPOINT_PUBLICATION"))
        self.unchanged()

    def test_authentically_signed_conflicting_checkpoint(self):
        cfg=copy.deepcopy(self.cfg)
        payload=dict(cfg["receipts"][-1]["payload"],checkpoint_sha256="f"*64)
        cfg["receipts"][-1]=self.f.s.envelope(payload,publication.DOMAIN,
            self.f.f.checkpoint_publication_private)
        cfg["expected_receipts_sha256"]=_digest(cfg["receipts"])
        self.assertEqual(self.f.verify(checkpoint_publication_config=cfg),
            (False,"INVALID_CHECKPOINT_PUBLICATION"))
        self.unchanged()

    def reuse(self,private,reason):
        self.f.f.checkpoint_publication_private["registry-pub-a"]=private
        self.f.build()
        self.assertEqual(self.f.verify(),(False,reason))
        self.unchanged()

    def test_retired_checkpoint_key_reuse(self):
        self.reuse(self.f.f.checkpoint_private["registry-cp-a"],
            "CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_current_checkpoint_key_reuse(self):
        self.reuse(self.f.f.checkpoint_rotations[2]["registry-cp-2-a"],
            "CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_historical_quarantine_key_reuse(self):
        self.reuse(self.f.s.initial["initial-a"],"CHECKPOINT_PUBLICATION_WITNESS_REUSE")

    def test_source_key_reuse(self):
        self.reuse(self.f.f.private["source-a"],"CHECKPOINT_PUBLICATION_WITNESS_REUSE")

    def test_observer_key_reuse(self):
        self.reuse(self.f.f.observer_private_a["qobs-a1"],"CHECKPOINT_PUBLICATION_WITNESS_REUSE")

    def test_publication_pin_mutation_during_replay(self):
        def replay(**kwargs):
            self.cfg["expected_receipts_sha256"]="f"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_publication_history_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.cfg["receipts"].pop()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
