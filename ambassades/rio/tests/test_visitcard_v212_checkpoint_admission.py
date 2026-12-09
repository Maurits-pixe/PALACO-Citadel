"""Verify mandatory signed custody checkpoint chain at every admission fence."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v204_external_custody_registry as registry
import visitcard_v215_rotated_custody_checkpoint as checkpoint
from visitcard_v74_trusted_time import _digest

class CheckpointAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.cfg=self.f.f.custody_checkpoint_config
        self.db=self.f.db

    def unchanged(self):
        self.f.unchanged()
        self.assertTrue(registry.inspect(db=self.db,identity=self.f.s.identity,
            **self.f.registry_config)[0])

    def test_authentic_checkpoint_chain_at_three_fences(self):
        with patch.object(admission,"verify_custody_checkpoint",
                wraps=admission.verify_custody_checkpoint) as verify:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verify.call_count,3)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def test_missing_checkpoint_configuration(self):
        self.assertEqual(self.f.verify(custody_checkpoint_config=None),
            (False,"CUSTODY_CHECKPOINT_REQUIRED"))
        self.unchanged()

    def test_truncated_checkpoint_chain(self):
        cfg=dict(self.cfg,checkpoints=self.cfg["checkpoints"][:-1])
        self.assertEqual(self.f.verify(custody_checkpoint_config=cfg),
            (False,"ROTATED_CUSTODY_CHECKPOINT_CHAIN_INVALID"))
        self.unchanged()

    def test_external_minimum_count(self):
        cfg=dict(self.cfg,minimum_count=4)
        self.assertEqual(self.f.verify(custody_checkpoint_config=cfg),
            (False,"ROTATED_CUSTODY_CHECKPOINT_ROLLBACK"))
        self.unchanged()

    def test_wrong_trusted_prefix(self):
        cfg=dict(self.cfg,trusted_checkpoint_sha256="f"*64)
        self.assertEqual(self.f.verify(custody_checkpoint_config=cfg),
            (False,"ROTATED_CUSTODY_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE"))
        self.unchanged()

    def test_forged_historical_signature(self):
        cfg=copy.deepcopy(self.cfg)
        sig=cfg["checkpoints"][0]["signatures"]
        sig["registry-cp-a"]=sig["registry-cp-b"]
        self.assertEqual(self.f.verify(custody_checkpoint_config=cfg),
            (False,"INVALID_ROTATED_CUSTODY_CHECKPOINT"))
        self.unchanged()

    def test_signed_conflicting_current_history(self):
        cfg=copy.deepcopy(self.cfg)
        payload=dict(cfg["checkpoints"][-1]["payload"],history_sha256="f"*64)
        env=self.f.s.envelope(payload,checkpoint.DOMAIN,self.f.f.checkpoint_rotations[2])
        cfg["checkpoints"][-1]=env
        cfg["expected_checkpoint_sha256"]=_digest(env)
        self.assertEqual(self.f.verify(custody_checkpoint_config=cfg),
            (False,"INVALID_ROTATED_CUSTODY_CHECKPOINT"))
        self.unchanged()

    def test_retired_quarantine_key_reuse(self):
        self.f.f.checkpoint_private["registry-cp-a"]=self.f.s.initial["initial-a"]
        self.f.build()
        self.assertEqual(self.f.verify(),(False,"CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))
        self.unchanged()

    def test_source_key_reuse(self):
        self.f.f.checkpoint_private["registry-cp-a"]=self.f.f.private["source-a"]
        self.f.build()
        self.assertEqual(self.f.verify(),(False,"CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))
        self.unchanged()

    def test_observer_key_reuse(self):
        self.f.f.checkpoint_private["registry-cp-a"]=self.f.f.observer_private_a["qobs-a1"]
        self.f.build()
        self.assertEqual(self.f.verify(),(False,"CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))
        self.unchanged()

    def test_checkpoint_mutation_during_replay(self):
        def replay(**kwargs):
            self.cfg["expected_checkpoint_sha256"]="f"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_checkpoint_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.cfg["checkpoints"].pop()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
