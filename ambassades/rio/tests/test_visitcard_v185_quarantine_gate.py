"""Exercise real admission transactions with an independently supplied test pin."""
import unittest
from unittest.mock import patch
import test_visitcard_v152_source_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v182_recovery_quarantine as quarantine
from visitcard_v74_trusted_time import _digest

class QuarantineGateTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SourceAdmissionTests("test_authentic_source_admission")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.r.f.db
        self.identity=self.f.r.f.identity

    def append_test_incident(self):
        # Direct SQL deliberately simulates a same-transaction privileged
        # mutation, not an authorized recovery decision.
        item=dict(sequence=1,identity=self.identity,incident_sha256="7"*64,
            recovery_sha256="8"*64,previous_sha256=quarantine.GENESIS)
        item["entry_sha256"]=_digest(item)
        self.db.execute("INSERT INTO main.rio_v182_recovery_quarantine VALUES (?,?,?,?,?,?)",
            tuple(item[k] for k in quarantine.FIELDS))
        return item

    def unchanged(self):
        self.f.unchanged()
        self.assertEqual(quarantine._read(self.db,self.identity),[])

    def test_missing_pin(self):
        self.assertEqual(self.f.verify(quarantine_history_sha256=None),
            (False,"RECOVERY_QUARANTINE_ANCHOR_REQUIRED"))
        self.unchanged()

    def test_wrong_pin(self):
        self.assertEqual(self.f.verify(quarantine_history_sha256="f"*64),
            (False,"RECOVERY_QUARANTINE_HISTORY_DIVERGENCE"))
        self.unchanged()

    def test_missing_register(self):
        self.db.execute("DROP TABLE main.rio_v182_recovery_quarantine")
        self.db.commit()
        self.assertFalse(self.f.verify()[0])
        self.f.unchanged()

    def test_active_quarantine_even_with_matching_pin(self):
        row=self.append_test_incident()
        self.db.commit()
        self.assertEqual(self.f.verify(quarantine_history_sha256=_digest([row])),
            (False,"RECOVERY_QUARANTINE_ACTIVE"))
        self.f.unchanged()
        self.assertEqual(quarantine._read(self.db,self.identity),[row])

    def test_mutation_during_replay_rolls_back(self):
        def replay(**kwargs):
            self.append_test_incident()
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"RECOVERY_QUARANTINE_HISTORY_DIVERGENCE"))
        self.unchanged()

    def test_mutation_after_journal_append_rolls_back(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.append_test_incident()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"RECOVERY_QUARANTINE_HISTORY_DIVERGENCE"))
        self.unchanged()
        self.assertEqual(self.db.execute("SELECT count(*) FROM main.sqlite_schema WHERE name='rio_v163_evidence'").fetchone(),(0,))

    def test_all_three_gates_on_success(self):
        with patch.object(admission,"_quarantine_ok",wraps=admission._quarantine_ok) as gate:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(gate.call_count,3)
        self.assertEqual(self.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(quarantine._read(self.db,self.identity),[])
