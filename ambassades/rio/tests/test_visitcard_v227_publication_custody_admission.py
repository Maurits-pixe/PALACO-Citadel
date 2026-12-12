"""Mandatory dual publication custody at the atomic admission boundary."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v204_external_custody_registry as registry
import visitcard_v224_publication_custody as custody
from visitcard_v74_trusted_time import _digest

class PublicationCustodyAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.cfg=self.f.f.publication_custody_config
        self.db=self.f.db

    def unchanged(self):
        self.f.unchanged()
        self.assertTrue(registry.inspect(db=self.db,identity=self.f.s.identity,
            **self.f.registry_config)[0])

    def test_authentic_dual_observers_at_three_fences(self):
        with patch.object(admission,"verify_publication_custody",
                wraps=admission.verify_publication_custody) as verifier:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verifier.call_count,3)
            for call in verifier.call_args_list:
                self.assertEqual(len(call.kwargs["observer_a"]["signatures"]),2)
                self.assertEqual(len(call.kwargs["observer_b"]["signatures"]),2)
                self.assertEqual(len(call.kwargs["publication_config"]["receipts"]),3)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def test_missing_custody_configuration(self):
        self.assertEqual(self.f.verify(publication_custody_config=None),
            (False,"PUBLICATION_CUSTODY_REQUIRED"))
        self.unchanged()

    def test_missing_second_observer(self):
        cfg=dict(self.cfg)
        del cfg["observer_b"]
        self.assertEqual(self.f.verify(publication_custody_config=cfg),
            (False,"PUBLICATION_CUSTODY_REQUIRED"))
        self.unchanged()

    def test_wrong_observer_pin(self):
        cfg=dict(self.cfg,expected_a_sha256="f"*64)
        self.assertEqual(self.f.verify(publication_custody_config=cfg),
            (False,"INVALID_PUBLICATION_CUSTODY"))
        self.unchanged()

    def test_wrong_roster_pin(self):
        cfg=dict(self.cfg,expected_roster_b_sha256="f"*64)
        self.assertEqual(self.f.verify(publication_custody_config=cfg),
            (False,"PUBLICATION_CUSTODY_ROSTER_DIVERGENCE"))
        self.unchanged()

    def test_forged_observer_signature(self):
        cfg=copy.deepcopy(self.cfg)
        sig=cfg["observer_a"]["signatures"]
        a,b=list(sig)
        sig[a]=sig[b]
        cfg["expected_a_sha256"]=_digest(cfg["observer_a"])
        self.assertEqual(self.f.verify(publication_custody_config=cfg),
            (False,"INVALID_PUBLICATION_CUSTODY"))
        self.unchanged()

    def conflicting(self,field,value,domain=custody.DOMAIN_B):
        cfg=copy.deepcopy(self.cfg)
        payload=dict(cfg["observer_b"]["payload"])
        payload[field]=value
        env=self.f.s.envelope(payload,domain,self.f.f.publication_observer_private_b)
        cfg["observer_b"]=env
        cfg["expected_b_sha256"]=_digest(env)
        self.assertEqual(self.f.verify(publication_custody_config=cfg),
            (False,"INVALID_PUBLICATION_CUSTODY"))
        self.unchanged()

    def test_signed_conflicting_publication_history(self):
        self.conflicting("publication_history_sha256","f"*64)

    def test_signed_conflicting_checkpoint_history(self):
        self.conflicting("checkpoint_history_sha256","f"*64)

    def test_signed_stale_count(self):
        self.conflicting("count",2)

    def test_cross_domain_signature(self):
        self.conflicting("observer","B",custody.DOMAIN_A)

    def reuse(self,private,reason):
        self.f.f.publication_observer_private_a["registry-obs-a1"]=private
        self.f.build()
        self.assertEqual(self.f.verify(),(False,reason))
        self.unchanged()

    def test_shared_observer_key(self):
        self.reuse(self.f.f.publication_observer_private_b["registry-obs-b1"],
            "PUBLICATION_CUSTODY_WITNESS_REUSE")

    def test_retired_checkpoint_key_reuse(self):
        self.reuse(self.f.f.checkpoint_private["registry-cp-a"],
            "CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_current_checkpoint_key_reuse(self):
        self.reuse(self.f.f.checkpoint_rotations[2]["registry-cp-2-a"],
            "CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_publication_key_reuse(self):
        self.reuse(self.f.f.checkpoint_publication_private["registry-pub-a"],
            "CHECKPOINT_PUBLICATION_WITNESS_REUSE")

    def test_historical_quarantine_key_reuse(self):
        self.reuse(self.f.s.initial["initial-a"],"PUBLICATION_CUSTODY_WITNESS_REUSE")

    def test_source_key_reuse(self):
        self.reuse(self.f.f.private["source-a"],"PUBLICATION_CUSTODY_WITNESS_REUSE")

    def test_earlier_observer_key_reuse(self):
        self.reuse(self.f.f.observer_private_a["qobs-a1"],"PUBLICATION_CUSTODY_WITNESS_REUSE")

    def test_observer_pin_mutation_during_replay(self):
        def replay(**kwargs):
            self.cfg["expected_a_sha256"]="f"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_observer_signature_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.cfg["observer_b"]["signatures"].clear()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
