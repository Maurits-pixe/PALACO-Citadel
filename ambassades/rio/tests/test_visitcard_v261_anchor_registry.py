"""Durable local anchor registry CAS and rollback regressions."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import visitcard_v260_anchor_registry as registry
from visitcard_v254_historical_snapshot import capture
from visitcard_v74_trusted_time import _digest

class AnchorRegistryTests(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path=str(Path(directory.name)/"anchors.sqlite")
        self.db=sqlite3.connect(self.path,timeout=0)
        self.addCleanup(self.db.close)
        self.identity="a"*64
        self.records=[{"generation":i} for i in range(3)]
        self.assertTrue(registry.initialize(db=self.db,identity=self.identity)[0])

    def advance(self,previous=0,current=3,db=None,records=None,**changes):
        records=self.records if records is None else records
        return registry.advance(**dict(dict(db=self.db if db is None else db,
            identity=self.identity,snapshot=capture(records[:current]),
            expected_previous_count=previous,
            expected_previous_sha256=_digest(self.records[:previous]),
            expected_count=current,expected_sha256=_digest(records[:current])),**changes))

    def state(self,count,db=None):
        target=self.db if db is None else db
        self.assertEqual(registry._read(target,self.identity),(count,_digest(self.records[:count])))
        self.assertFalse(target.in_transaction)

    def test_genesis(self):
        self.state(0)

    def test_authentic_successive_advances(self):
        for n in range(1,4):
            self.assertEqual(self.advance(n-1,n),(True,"ANCHOR_REGISTRY_ADVANCED_HOLD"))
            self.state(n)

    def test_idempotent_current(self):
        self.assertTrue(self.advance()[0])
        self.assertEqual(self.advance(3,3),(True,"ANCHOR_REGISTRY_ALREADY_CURRENT_HOLD"))
        self.state(3)

    def test_initialize_does_not_reset(self):
        self.assertTrue(self.advance()[0])
        self.assertTrue(registry.initialize(db=self.db,identity=self.identity)[0])
        self.state(3)

    def test_stale_writer(self):
        self.assertTrue(self.advance(0,2)[0])
        self.assertEqual(self.advance(0,3),(False,"ANCHOR_REGISTRY_PREDECESSOR_DIVERGENCE"))
        self.state(2)

    def test_rollback(self):
        self.assertTrue(self.advance()[0])
        self.assertEqual(self.advance(3,2),(False,"HISTORICAL_SNAPSHOT_ROLLBACK"))
        self.state(3)

    def test_conflicting_prefix(self):
        self.assertTrue(self.advance(0,2)[0])
        changed=[{"generation":99}]+self.records[1:]
        self.assertEqual(self.advance(2,3,records=changed),
            (False,"HISTORICAL_SNAPSHOT_TRUSTED_PREFIX_DIVERGENCE"))
        self.state(2)

    def test_same_count_conflict(self):
        self.assertTrue(self.advance()[0])
        changed=[{"generation":99}]+self.records[1:]
        self.assertEqual(self.advance(3,3,records=changed),
            (False,"HISTORICAL_SNAPSHOT_TRUSTED_PREFIX_DIVERGENCE"))
        self.state(3)

    def test_wrong_current_pin(self):
        self.assertEqual(self.advance(expected_sha256="f"*64),
            (False,"HISTORICAL_SNAPSHOT_EXTERNAL_ANCHOR_DIVERGENCE"))
        self.state(0)

    def test_wrong_identity(self):
        self.assertEqual(self.advance(identity="b"*64),(False,"INVALID_ANCHOR_REGISTRY"))
        self.state(0)

    def test_reopen(self):
        self.assertTrue(self.advance(0,2)[0])
        other=sqlite3.connect(self.path,timeout=0)
        self.addCleanup(other.close)
        self.state(2,other)
        self.assertTrue(self.advance(2,3,db=other)[0])
        self.state(3)

    def test_competing_writer_lock(self):
        other=sqlite3.connect(self.path,timeout=0)
        self.addCleanup(other.close)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertEqual(self.advance(db=other),(False,"INVALID_ANCHOR_REGISTRY"))
            self.assertFalse(other.in_transaction)
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()
        self.assertTrue(self.advance(db=other)[0])
        self.state(3)

    def test_caller_transaction_preserved(self):
        self.db.execute("BEGIN")
        try:
            self.assertEqual(self.advance(),(False,"INVALID_ANCHOR_REGISTRY_RUNTIME"))
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()
        self.state(0)

    def test_readback_failure_rolls_back(self):
        original=registry._read
        calls=[]
        def read(db,identity):
            result=original(db,identity)
            calls.append(result)
            return result if len(calls)==1 else (0,registry.GENESIS)
        with patch.object(registry,"_read",side_effect=read):
            self.assertEqual(self.advance(),(False,"ANCHOR_REGISTRY_CAS_DIVERGENCE"))
        self.assertEqual(len(calls),2)
        self.state(0)

    def test_update_abort_rolls_back(self):
        self.db.execute("CREATE TRIGGER reject_update BEFORE UPDATE ON "+registry.TABLE+
            " BEGIN SELECT RAISE(ABORT,'test failure'); END")
        self.db.commit()
        self.assertEqual(self.advance(),(False,"INVALID_ANCHOR_REGISTRY"))
        self.state(0)

    def test_restored_backup_against_new_external_minimum(self):
        backup=sqlite3.connect(":memory:")
        self.addCleanup(backup.close)
        self.db.backup(backup)
        self.assertTrue(self.advance(0,2)[0])
        self.assertEqual(self.advance(2,3,db=backup),
            (False,"ANCHOR_REGISTRY_PREDECESSOR_DIVERGENCE"))
        self.state(0,backup)
        self.state(2)

    def test_execution_denied(self):
        self.assertFalse(registry.execution_permitted())
