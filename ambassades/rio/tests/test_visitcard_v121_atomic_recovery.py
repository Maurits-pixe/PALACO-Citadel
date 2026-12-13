import sqlite3
import unittest
from unittest.mock import patch
import test_visitcard_v120_recovery_gate as fixture
import visitcard_v121_atomic_recovery as atomic
import visitcard_v118_quarantine_gate as custody

class AtomicRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RecoveryGateTests("test_empty_registry_and_signed_custody")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.args=dict(self.f.args)

    def verify(self,calls=0,side_effect=None,**changes):
        args=dict(self.args)
        args.update(changes)
        with patch.object(custody,"verify_rotated_attested_replay",
                return_value=(True,"TEST_REPLAY"),side_effect=side_effect) as mock:
            result=atomic.verify_atomic_recovery(**args)
            self.assertEqual(mock.call_count,calls)
        return result

    def test_empty_registry_releases_fence(self):
        self.assertEqual(self.verify(1),(True,"TEST_REPLAY"))
        self.assertFalse(self.f.r.db.in_transaction)

    def test_concurrent_writer_fenced_then_can_commit(self):
        def replay(**kwargs):
            self.assertTrue(self.f.r.db.in_transaction)
            other=sqlite3.connect(self.f.r.path,timeout=0)
            try:
                self.assertEqual(self.f.r.append(other),
                    (False,"INCIDENT_TRANSACTION_FAILED"))
            finally:
                other.close()
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(1,side_effect=replay),(True,"TEST_REPLAY"))
        self.assertTrue(self.f.r.append()[0])
        self.assertFalse(self.verify()[0])

    def test_existing_writer_blocks_verification(self):
        other=sqlite3.connect(self.f.r.path,timeout=0)
        self.f.r.db.execute("PRAGMA busy_timeout=0")
        try:
            other.execute("BEGIN IMMEDIATE")
            self.assertEqual(self.verify(),(False,"ATOMIC_RECOVERY_FAILED"))
        finally:
            other.close()

    def test_existing_caller_transaction_preserved(self):
        self.f.r.db.execute("BEGIN")
        try:
            self.assertEqual(self.verify(),(False,"INVALID_ATOMIC_RECOVERY_RUNTIME"))
            self.assertTrue(self.f.r.db.in_transaction)
        finally:
            self.f.r.db.rollback()

    def test_committed_conflict_blocks(self):
        self.assertTrue(self.f.r.append()[0])
        self.assertEqual(self.verify(pinned_ledger_sha256=self.f.r.full),
            (False,"ATOMIC_RECOVERY_AUTHENTIC_SNAPSHOT_CONFLICT_QUARANTINED"))
        self.assertFalse(self.f.r.db.in_transaction)

    def test_downstream_denial_releases_fence(self):
        self.assertEqual(self.verify(1,side_effect=lambda **kw:(False,"TEST_DENIAL")),
            (False,"TEST_DENIAL"))
        self.assertFalse(self.f.r.db.in_transaction)

    def test_lost_transaction_denied(self):
        def replay(**kwargs):
            self.f.r.db.rollback()
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(1,side_effect=replay),
            (False,"ATOMIC_RECOVERY_FENCE_LOST"))

    def test_execution_denied(self):
        self.assertFalse(atomic.execution_permitted())
