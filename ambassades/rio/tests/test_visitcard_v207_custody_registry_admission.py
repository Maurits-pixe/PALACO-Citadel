"""Require exact durable registry evidence at the central transaction boundary."""
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v204_external_custody_registry as registry
from visitcard_v74_trusted_time import _digest

class RegistryAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.identity=self.f.s.identity

    def history(self):
        self.db.execute("BEGIN")
        try:
            return registry.read_history(self.db,self.identity)
        finally:
            self.db.rollback()

    def unchanged(self):
        self.f.unchanged()
        self.assertTrue(registry.inspect(db=self.db,identity=self.identity,
            **self.f.registry_config)[0])

    def test_authentic_registry_at_three_fences(self):
        with patch.object(registry,"read_history",wraps=registry.read_history) as verify:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verify.call_count,3)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def test_missing_registry_anchor(self):
        self.assertEqual(self.f.verify(custody_registry_config=None),
            (False,"CUSTODY_REGISTRY_ANCHOR_REQUIRED"))
        self.unchanged()

    def test_wrong_history_anchor(self):
        cfg=dict(self.f.registry_config,expected_history_sha256="f"*64)
        self.assertEqual(self.f.verify(custody_registry_config=cfg),
            (False,"CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.unchanged()

    def test_wrong_end_anchor(self):
        cfg=dict(self.f.registry_config,expected_end_sha256="f"*64)
        self.assertEqual(self.f.verify(custody_registry_config=cfg),
            (False,"CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.unchanged()

    def test_registry_anchor_mutation_during_replay(self):
        cfg=dict(self.f.registry_config)
        def replay(**kwargs):
            cfg["expected_end_sha256"]="f"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(custody_registry_config=cfg,side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_registry_anchor_mutation_after_journal(self):
        cfg=dict(self.f.registry_config)
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            cfg["expected_history_sha256"]="f"*64
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(custody_registry_config=cfg),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def remove_tail(self):
        self.db.execute("DROP TRIGGER main.rio_v204_no_delete")
        self.db.execute("DELETE FROM main.rio_v204_external_custody WHERE generation=2")

    def test_privileged_removal_during_replay_rolls_back(self):
        before=self.history()
        def replay(**kwargs):
            self.remove_tail()
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.unchanged()
        self.assertEqual(self.history(),before)

    def test_privileged_removal_after_journal_rolls_back(self):
        before=self.history()
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.remove_tail()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),(False,"CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.unchanged()
        self.assertEqual(self.history(),before)

    def test_older_registry_with_matching_old_anchors_denied(self):
        self.remove_tail()
        self.db.commit()
        old=self.history()
        cfg=dict(expected_history_sha256=_digest(old),expected_end_sha256=old[-1]["entry_sha256"])
        self.assertEqual(self.f.verify(custody_registry_config=cfg),
            (False,"CUSTODY_REGISTRY_CURRENT_ENTRY_DIVERGENCE"))
        self.f.unchanged()

    def test_empty_registry_even_with_matching_anchors_denied(self):
        self.remove_tail()
        self.db.execute("DELETE FROM main.rio_v204_external_custody")
        self.db.commit()
        cfg=dict(expected_history_sha256=_digest([]),expected_end_sha256=registry.GENESIS)
        self.assertEqual(self.f.verify(custody_registry_config=cfg),
            (False,"CUSTODY_REGISTRY_CURRENT_ENTRY_REQUIRED"))
        self.f.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
