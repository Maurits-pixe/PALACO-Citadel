"""Durable publication custody index at the atomic admission boundary."""
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v228_publication_custody_registry as registry
from visitcard_v74_trusted_time import _digest

class DurablePublicationAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.cfg=self.f.f.publication_registry_config
        self.identity=self.f.s.identity
        self.db.execute("BEGIN")
        try:
            self.history=registry.read_history(self.db,self.identity)
        finally:
            self.db.rollback()

    def unchanged(self):
        self.f.unchanged()
        self.assertTrue(registry.inspect(db=self.db,identity=self.identity,
            expected_history_sha256=_digest(self.history),
            expected_end_sha256=self.history[-1]["entry_sha256"])[0])

    def test_authentic_registry_at_three_fences(self):
        with patch.object(registry,"read_history",wraps=registry.read_history) as reader:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(reader.call_count,3)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def test_missing_registry_anchor(self):
        self.assertEqual(self.f.verify(publication_registry_config=None),
            (False,"PUBLICATION_CUSTODY_REGISTRY_ANCHOR_REQUIRED"))
        self.unchanged()

    def test_wrong_history_anchor(self):
        self.assertEqual(self.f.verify(publication_registry_config=dict(self.cfg,
            expected_history_sha256="f"*64)),(False,"PUBLICATION_CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.unchanged()

    def test_wrong_end_anchor(self):
        self.assertEqual(self.f.verify(publication_registry_config=dict(self.cfg,
            expected_end_sha256="f"*64)),(False,"PUBLICATION_CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.unchanged()

    def test_older_trusted_prefix_not_current(self):
        cfg=dict(expected_history_sha256=_digest(self.history[:-1]),
            expected_end_sha256=self.history[-2]["entry_sha256"])
        self.assertEqual(self.f.verify(publication_registry_config=cfg),
            (False,"PUBLICATION_CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.unchanged()

    def test_empty_registry_even_with_matching_anchors(self):
        self.db.execute("DROP TRIGGER main.rio_v228_no_delete")
        self.db.execute("DELETE FROM main.rio_v228_publication_custody")
        self.db.commit()
        self.assertEqual(self.f.verify(publication_registry_config=dict(
            expected_history_sha256=_digest([]),expected_end_sha256=registry.GENESIS)),
            (False,"PUBLICATION_CUSTODY_REGISTRY_CURRENT_ENTRY_REQUIRED"))
        self.f.unchanged()

    def test_old_registry_even_with_matching_anchors(self):
        self.db.execute("DROP TRIGGER main.rio_v228_no_delete")
        self.db.execute("DELETE FROM main.rio_v228_publication_custody WHERE generation=2")
        self.db.commit()
        self.assertEqual(self.f.verify(publication_registry_config=dict(
            expected_history_sha256=_digest(self.history[:-1]),
            expected_end_sha256=self.history[-2]["entry_sha256"])),
            (False,"PUBLICATION_CUSTODY_REGISTRY_CURRENT_ENTRY_DIVERGENCE"))
        self.f.unchanged()

    def test_anchor_mutation_during_replay(self):
        def replay(**kwargs):
            self.cfg["expected_end_sha256"]="f"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_anchor_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.cfg["expected_history_sha256"]="f"*64
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def remove_latest(self):
        self.db.execute("DROP TRIGGER main.rio_v228_no_delete")
        self.db.execute("DELETE FROM main.rio_v228_publication_custody WHERE generation=2")

    def test_registry_removal_during_replay(self):
        def replay(**kwargs):
            self.remove_latest()
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"PUBLICATION_CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.unchanged()

    def test_registry_removal_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.remove_latest()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"PUBLICATION_CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
