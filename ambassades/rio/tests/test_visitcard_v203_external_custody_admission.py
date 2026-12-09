"""Exercise real external custody signatures at the local transaction boundary."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
from visitcard_v200_external_custody import DOMAIN_B
from visitcard_v74_trusted_time import _digest

class ExternalCustodyAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_authentic_four_signatures_at_three_fences(self):
        with patch.object(admission,"verify_external_custody",
                wraps=admission.verify_external_custody) as verify:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verify.call_count,3)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.f.db.in_transaction)

    def test_missing_external_custody(self):
        self.assertEqual(self.f.verify(external_custody_config=None),
            (False,"EXTERNAL_CUSTODY_REQUIRED"))
        self.f.unchanged()

    def test_stale_genesis_manifest(self):
        self.assertEqual(self.f.verify(external_custody_config=self.f.f.external_custody_config),
            (False,"INVALID_EXTERNAL_CUSTODY"))
        self.f.unchanged()

    def test_authentically_signed_divergent_observation(self):
        cfg=copy.deepcopy(self.f.custody_config)
        p=dict(cfg["observer_b"]["payload"],publication_history_sha256="f"*64)
        env=self.f.s.envelope(p,DOMAIN_B,self.f.f.observer_private_b)
        cfg.update(observer_b=env,expected_b_sha256=_digest(env))
        self.assertEqual(self.f.verify(external_custody_config=cfg),
            (False,"INVALID_EXTERNAL_CUSTODY"))
        self.f.unchanged()

    def test_authentic_source_key_reuse(self):
        base=self.f.f
        base.observer_private_a["qobs-a1"]=base.private["source-a"]
        self.f.build()
        self.assertEqual(self.f.verify(),(False,"EXTERNAL_CUSTODY_WITNESS_REUSE"))
        self.f.unchanged()

    def test_historical_quarantine_key_reuse(self):
        self.f.f.observer_private_b["qobs-b1"]=self.f.s.initial["initial-a"]
        self.f.build()
        self.assertEqual(self.f.verify(),(False,"QUARANTINE_HISTORICAL_WITNESS_REUSE"))
        self.f.unchanged()

    def test_publication_key_reuse(self):
        self.f.f.observer_private_a["qobs-a1"]=self.f.f.publication_private["qpub-a"]
        self.f.build()
        self.assertEqual(self.f.verify(),(False,"SUCCESSION_PUBLICATION_WITNESS_REUSE"))
        self.f.unchanged()

    def test_forged_signature_with_recomputed_pin(self):
        cfg=copy.deepcopy(self.f.custody_config)
        sig=cfg["observer_b"]["signatures"]
        sig["qobs-b1"]=sig["qobs-b2"]
        cfg["expected_b_sha256"]=_digest(cfg["observer_b"])
        self.assertFalse(self.f.verify(external_custody_config=cfg)[0])
        self.f.unchanged()

    def test_custody_mutation_during_replay(self):
        def replay(**kwargs):
            self.f.custody_config["expected_a_sha256"]="0"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()

    def test_custody_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.f.custody_config["observer_b"]["payload"]["generation"]=0
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
