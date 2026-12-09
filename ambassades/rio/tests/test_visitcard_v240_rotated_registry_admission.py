"""Generation-specific publication registry checkpoints at the atomic admission boundary."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v228_publication_custody_registry as registry
import visitcard_v237_rotated_publication_registry_checkpoint as checkpoint
from visitcard_v74_trusted_time import _digest

class RotatedRegistryAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.cfg=self.f.f.publication_registry_checkpoint_config

    def unchanged(self):
        self.f.unchanged()
        self.assertTrue(registry.inspect(db=self.db,identity=self.f.s.identity,
            **self.f.f.publication_registry_config)[0])

    def test_authentic_three_generations_at_three_fences(self):
        with patch.object(admission,"verify_publication_registry_checkpoint",
                wraps=admission.verify_publication_registry_checkpoint) as verifier:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verifier.call_count,3)
            for call in verifier.call_args_list:
                self.assertEqual(len(call.kwargs["checkpoints"]),3)
                self.assertEqual(len(call.kwargs["succession_config"]["history"]),2)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def deny(self,cfg,reason):
        self.assertEqual(self.f.verify(publication_registry_checkpoint_config=cfg),(False,reason))
        self.unchanged()

    def test_missing_checkpoint_configuration(self):
        self.deny(None,"PUBLICATION_REGISTRY_CHECKPOINT_REQUIRED")

    def test_missing_succession_configuration(self):
        self.deny(dict(self.cfg,succession_config=None),"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_REQUIRED")

    def test_truncated_checkpoint_chain(self):
        self.deny(dict(self.cfg,checkpoints=self.cfg["checkpoints"][:-1]),
            "ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_INVALID")

    def test_future_minimum(self):
        self.deny(dict(self.cfg,minimum_count=4),"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_ROLLBACK")

    def test_wrong_trusted_prefix(self):
        self.deny(dict(self.cfg,trusted_checkpoint_sha256="f"*64),
            "ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE")

    def test_wrong_current_pin(self):
        self.deny(dict(self.cfg,expected_checkpoint_sha256="f"*64),
            "ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CURRENT_PIN_DIVERGENCE")

    def test_forged_historical_signature(self):
        cfg=copy.deepcopy(self.cfg)
        sig=cfg["checkpoints"][0]["signatures"]
        a,b=list(sig)
        sig[a]=sig[b]
        self.deny(cfg,"INVALID_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT")

    def test_retired_signers_cannot_sign_current(self):
        cfg=copy.deepcopy(self.cfg)
        cfg["checkpoints"][-1]=self.f.s.envelope(cfg["checkpoints"][-1]["payload"],
            checkpoint.DOMAIN,self.f.f.publication_registry_checkpoint_private)
        cfg["expected_checkpoint_sha256"]=_digest(cfg["checkpoints"][-1])
        self.deny(cfg,"INVALID_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT")

    def test_authentically_signed_conflicting_history(self):
        cfg=copy.deepcopy(self.cfg)
        payload=dict(cfg["checkpoints"][-1]["payload"],history_sha256="f"*64)
        cfg["checkpoints"][-1]=self.f.s.envelope(payload,checkpoint.DOMAIN,
            self.f.f.publication_registry_checkpoint_rotations[2])
        cfg["expected_checkpoint_sha256"]=_digest(cfg["checkpoints"][-1])
        self.deny(cfg,"INVALID_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT")

    def reuse(self,private,generation=0):
        group=(self.f.f.publication_registry_checkpoint_private if generation==0
            else self.f.f.publication_registry_checkpoint_rotations[generation])
        group[next(iter(group))]=private
        self.f.build()
        self.assertEqual(self.f.verify(),(False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))
        self.unchanged()

    def test_historical_quarantine_key_reuse(self):
        self.reuse(self.f.s.initial["initial-a"])

    def test_retired_checkpoint_key_reuse(self):
        self.reuse(self.f.f.checkpoint_private["registry-cp-a"])

    def test_publication_observer_key_reuse(self):
        self.reuse(self.f.f.publication_observer_private_a["registry-obs-a1"],2)

    def test_source_key_reuse(self):
        self.reuse(self.f.f.private["source-a"],1)

    def test_checkpoint_mutation_during_replay(self):
        def replay(**kwargs):
            self.cfg["expected_checkpoint_sha256"]="f"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_succession_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.cfg["succession_config"]["history"].pop()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
