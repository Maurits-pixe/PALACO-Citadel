"""Rotated checkpoint succession at the atomic source admission boundary."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v204_external_custody_registry as registry
import visitcard_v215_rotated_custody_checkpoint as checkpoint
from visitcard_v74_trusted_time import _digest

class RotatedCheckpointAdmissionTests(unittest.TestCase):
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

    def test_authentic_three_generation_chain_at_three_fences(self):
        with patch.object(admission,"verify_custody_checkpoint",
                wraps=admission.verify_custody_checkpoint) as verifier:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verifier.call_count,3)
            for call in verifier.call_args_list:
                self.assertEqual(len(call.kwargs["succession_config"]["history"]),2)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def test_fixed_roster_legacy_contract_denied(self):
        cfg=dict(self.cfg)
        cfg.pop("succession_config")
        self.assertEqual(self.f.verify(custody_checkpoint_config=cfg),
            (False,"CUSTODY_CHECKPOINT_REQUIRED"))
        self.unchanged()

    def test_current_checkpoint_signed_by_retired_roster(self):
        cfg=copy.deepcopy(self.cfg)
        env=self.f.s.envelope(cfg["checkpoints"][-1]["payload"],
            checkpoint.DOMAIN,self.f.f.checkpoint_private)
        cfg["checkpoints"][-1]=env
        cfg["expected_checkpoint_sha256"]=_digest(env)
        self.assertEqual(self.f.verify(custody_checkpoint_config=cfg),
            (False,"INVALID_ROTATED_CUSTODY_CHECKPOINT"))
        self.unchanged()

    def test_retired_intermediate_checkpoint_key_reuses_source_key(self):
        self.f.f.checkpoint_rotations[1]["registry-cp-1-a"]=self.f.f.private["source-a"]
        self.f.build()
        self.assertEqual(self.f.verify(),
            (False,"CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))
        self.unchanged()

    def test_current_checkpoint_key_reuses_observer_key(self):
        self.f.f.checkpoint_rotations[2]["registry-cp-2-a"]=self.f.f.observer_private_a["qobs-a1"]
        self.f.build()
        self.assertEqual(self.f.verify(),
            (False,"CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))
        self.unchanged()

    def test_forged_incoming_rotation(self):
        cfg=copy.deepcopy(self.cfg)
        lineage=cfg["succession_config"]
        sig=lineage["history"][-1]["incoming"]["signatures"]
        a,b=list(sig)
        sig[a]=sig[b]
        lineage["expected_history_sha256"]=_digest(lineage["history"])
        self.assertEqual(self.f.verify(custody_checkpoint_config=cfg),
            (False,"INVALID_CUSTODY_CHECKPOINT_SUCCESSION"))
        self.unchanged()

    def test_succession_pin_mutation_during_replay(self):
        def replay(**kwargs):
            self.cfg["succession_config"]["expected_history_sha256"]="f"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_succession_history_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.cfg["succession_config"]["history"].pop()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_minimum_count_requires_trusted_succession_prefix(self):
        cfg=dict(self.cfg,minimum_count=2,
            trusted_checkpoint_sha256=_digest(self.cfg["checkpoints"][1]))
        self.assertEqual(self.f.verify(custody_checkpoint_config=cfg),
            (False,"ROTATED_CUSTODY_CHECKPOINT_GENERATION_DIVERGENCE"))
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
