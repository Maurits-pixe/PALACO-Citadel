import hashlib
import sqlite3
import unittest
from visitcard_v112_snapshot import isolated_runtime, ROLES, execution_permitted

class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.snapshots={}
        self.pins={}
        self.sources={}
        for role in ROLES:
            db=sqlite3.connect(":memory:")
            self.addCleanup(db.close)
            db.execute("CREATE TABLE evidence(value TEXT)")
            db.execute("INSERT INTO evidence VALUES (?)",(role,))
            db.commit()
            body=db.serialize()
            self.sources[role]=db
            self.snapshots[role]=body
            self.pins[role]=hashlib.sha256(body).hexdigest()

    def test_isolated_readback(self):
        with isolated_runtime(self.snapshots,self.pins) as runtime:
            for role,db in runtime.items():
                self.assertEqual(db.execute("SELECT value FROM evidence").fetchone(),(role,))
                self.assertEqual(db.execute("PRAGMA query_only").fetchone(),(1,))

    def test_source_change_does_not_change_snapshot(self):
        with isolated_runtime(self.snapshots,self.pins) as runtime:
            self.sources["handoff_db"].execute("UPDATE evidence SET value='changed'")
            self.sources["handoff_db"].commit()
            self.assertEqual(runtime["handoff_db"].execute("SELECT value FROM evidence").fetchone(),("handoff_db",))

    def test_write_denied(self):
        with isolated_runtime(self.snapshots,self.pins) as runtime:
            with self.assertRaises(sqlite3.OperationalError):
                runtime["handoff_db"].execute("DELETE FROM evidence")

    def test_tampered_pin_denied(self):
        self.pins["handoff_db"]="0"*64
        with self.assertRaises(ValueError):
            with isolated_runtime(self.snapshots,self.pins): pass

    def test_role_swap_denied(self):
        a,b=ROLES[:2]
        self.snapshots[a],self.snapshots[b]=self.snapshots[b],self.snapshots[a]
        with self.assertRaises(ValueError):
            with isolated_runtime(self.snapshots,self.pins): pass

    def test_duplicate_snapshot_denied(self):
        a,b=ROLES[:2]
        self.snapshots[b]=self.snapshots[a]
        self.pins[b]=self.pins[a]
        with self.assertRaises(ValueError):
            with isolated_runtime(self.snapshots,self.pins): pass

    def test_missing_role_denied(self):
        del self.snapshots[ROLES[0]]
        with self.assertRaises(ValueError):
            with isolated_runtime(self.snapshots,self.pins): pass

    def test_closed_after_context(self):
        with isolated_runtime(self.snapshots,self.pins) as runtime:
            db=runtime["handoff_db"]
        with self.assertRaises(sqlite3.ProgrammingError):
            db.execute("SELECT 1")

    def test_execution_denied(self):
        self.assertFalse(execution_permitted())
