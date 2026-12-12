"""Real signed quarantine checkpoints at the central admission boundary."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v152_source_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v182_recovery_quarantine as quarantine
import visitcard_v204_external_custody_registry as registry
import visitcard_v228_publication_custody_registry as publication_registry
from visitcard_v74_trusted_time import _digest

class SignedTripleGateTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SourceAdmissionTests("test_authentic_source_admission")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.r.f.db
        self.identity=self.f.r.f.identity

    def unchanged(self):
        self.f.unchanged()
        self.assertEqual(quarantine._read(self.db,self.identity),[])
        self.assertEqual(self.db.execute("SELECT count(*) FROM main.sqlite_schema WHERE name='rio_v163_evidence'").fetchone(),(0,))

    def test_missing_signed_checkpoint(self):
        self.assertEqual(self.f.verify(quarantine_checkpoint_config=None),
            (False,"SIGNED_QUARANTINE_CHECKPOINT_REQUIRED"))
        self.unchanged()

    def test_forged_current_signature_with_new_pin(self):
        config=copy.deepcopy(self.f.quarantine_checkpoint_config)
        env=config["checkpoint"]
        env["signatures"]["qcp-a"]=env["signatures"]["qcp-b"]
        config["expected_checkpoint_sha256"]=_digest(env)
        self.assertEqual(self.f.verify(quarantine_checkpoint_config=config),
            (False,"SIGNED_QUARANTINE_CHECKPOINT_INVALID"))
        self.unchanged()

    def test_forged_predecessor_signature_with_new_pin(self):
        config=copy.deepcopy(self.f.quarantine_checkpoint_config)
        env=copy.deepcopy(config["previous_checkpoint"])
        env["signatures"]["qcp-a"]=env["signatures"]["qcp-b"]
        config.update(previous_checkpoint=env,expected_previous_sha256=_digest(env))
        self.assertEqual(self.f.verify(quarantine_checkpoint_config=config),
            (False,"SIGNED_QUARANTINE_CHECKPOINT_INVALID"))
        self.unchanged()

    def register_alternative_test_genesis(self):
        # A separate synthetic trust universe, not a production history rewrite.
        self.db.execute("DROP TABLE main.rio_v204_external_custody")
        self.db.commit()
        registry.initialize(self.db,identity=self.identity)
        self.db.execute("DROP TABLE IF EXISTS main.rio_v228_publication_custody")
        self.db.commit()
        publication_registry.initialize(self.db,identity=self.identity)
        self.f.sign_quarantine()

    def test_authentic_state_witness_reuse(self):
        self.f.quarantine_private=self.f.state_private
        self.f.quarantine_keys=self.f.state_keys
        self.register_alternative_test_genesis()
        self.assertEqual(self.f.verify(),(False,"QUARANTINE_CHECKPOINT_WITNESS_REUSE"))
        self.unchanged()

    def test_authentic_source_key_reuse_under_different_names(self):
        self.f.quarantine_private["qcp-a"]=self.f.private["source-a"]
        self.f.quarantine_keys["qcp-a"]=self.f.keys["source-a"]
        self.register_alternative_test_genesis()
        self.assertEqual(self.f.verify(),(False,"QUARANTINE_CHECKPOINT_WITNESS_REUSE"))
        self.unchanged()

    def test_checkpoint_mutation_during_replay(self):
        def replay(**kwargs):
            self.f.quarantine_checkpoint_config["expected_checkpoint_sha256"]="0"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_predecessor_mutation_after_journal_append(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.f.quarantine_checkpoint_config["expected_previous_sha256"]="0"*64
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),(False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_three_real_signature_verifications(self):
        with patch.object(admission,"verify_quarantine_checkpoint",
                wraps=admission.verify_quarantine_checkpoint) as verifier:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verifier.call_count,3)
        self.assertEqual(self.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
