import sqlite3
import tempfile
import unittest
from pathlib import Path
import test_visitcard_v117_snapshot_conflicts as fixture
import visitcard_v119_incident_registry as registry
from visitcard_v74_trusted_time import _digest

class IncidentRegistryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SnapshotConflictTests("test_authentic_equivocation")
        self.f.setUp()
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"incidents.sqlite"
        self.db=sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        registry.initialize(self.db)
        self.empty=_digest([])
        self.full=_digest([self.f.record])

    def append(self,db=None,**changes):
        args=dict(record=self.f.record,snapshot_succession=self.f.succession,
                  expected_current_sha256=self.empty,expected_next_sha256=self.full)
        args.update(changes)
        return registry.append_incident(self.db if db is None else db,**args)

    def inspect(self,db=None,pin=None,previous=None):
        previous=[] if previous is None else previous
        return registry.inspect_registry(self.db if db is None else db,
            snapshot_succession=self.f.succession,previous_ledger=previous,
            pinned_previous_sha256=_digest(previous),
            pinned_ledger_sha256=self.full if pin is None else pin)

    def test_empty_registry(self):
        self.assertTrue(self.inspect(pin=self.empty)[0])

    def test_authentic_append_and_reopen(self):
        self.assertEqual(self.append(),(True,"INCIDENT_COMMITTED_QUARANTINE_HOLD"))
        with sqlite3.connect(self.path) as other:
            try:
                self.assertEqual(self.inspect(other),(False,"AUTHENTIC_SNAPSHOT_CONFLICT_QUARANTINED"))
            finally:
                other.close()

    def test_stale_writer_rejected(self):
        self.assertTrue(self.append()[0])
        other=sqlite3.connect(self.path)
        try:
            self.assertEqual(self.append(other),(False,"INCIDENT_CAS_MISMATCH"))
        finally:
            other.close()

    def test_wrong_next_pin_leaves_no_record(self):
        self.assertFalse(self.append(expected_next_sha256="f"*64)[0])
        self.assertTrue(self.inspect(pin=self.empty)[0])
        self.assertFalse(self.db.in_transaction)

    def test_forged_evidence_not_persisted(self):
        self.f.record["right"]["signatures"]=self.f.record["left"]["signatures"]
        self.assertFalse(self.append(expected_next_sha256=_digest([self.f.record]))[0])
        self.assertTrue(self.inspect(pin=self.empty)[0])

    def test_external_pin_detects_deletion(self):
        self.assertTrue(self.append()[0])
        self.db.execute("DELETE FROM rio_v119_incidents")
        self.db.commit()
        self.assertEqual(self.inspect(),(False,"SNAPSHOT_CONFLICT_LEDGER_ROLLBACK_OR_FORK"))

    def test_stored_digest_tamper(self):
        self.assertTrue(self.append()[0])
        self.db.execute("UPDATE rio_v119_incidents SET record_sha256=?",("f"*64,))
        self.db.commit()
        self.assertEqual(self.inspect(),(False,"INVALID_INCIDENT_REGISTRY"))

    def test_interrupted_uncommitted_insert_rolls_back(self):
        other=sqlite3.connect(self.path)
        other.execute("BEGIN IMMEDIATE")
        other.execute("INSERT INTO rio_v119_incidents VALUES (1,'{}',?)",("f"*64,))
        other.close()
        self.assertTrue(self.inspect(pin=self.empty)[0])

    def test_missing_schema_not_initialized_by_inspector(self):
        other=sqlite3.connect(":memory:")
        try:
            self.assertEqual(self.inspect(other,pin=self.empty),(False,"INVALID_INCIDENT_REGISTRY"))
        finally:
            other.close()

    def test_execution_denied(self):
        self.assertFalse(registry.execution_permitted())
