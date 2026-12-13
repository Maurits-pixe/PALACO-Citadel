"""Real SQLite and signatures; downstream historical replay remains isolated."""
import sqlite3
import unittest
from unittest.mock import patch
import test_visitcard_v129_atomic_highwater as fixture
import visitcard_v130_atomic_publication as atomic
import visitcard_v130_publication_outbox as outbox
import visitcard_v118_quarantine_gate as custody
from visitcard_v74_trusted_time import _digest

class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.AtomicHighwaterTests("test_consumption_pending_external_checkpoint")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.f.db
        outbox.initialize(self.db)
        self.history=[dict(sequence=1,challenge=self.f.f.args["challenge"],
            receipt_sha256=_digest(self.f.f.args["receipt"]))]
        self.recovery=dict(identity=self.f.f.identity,
            prior_checkpoint_sha256=self.f.anchor["pinned_checkpoint_sha256"],
            previous_history=[],next_history=self.history)

    def verify(self,**changes):
        args=dict(self.f.f.args,highwater=self.f.anchor)
        args.update(changes)
        with patch.object(custody,"verify_rotated_attested_replay",
                return_value=(True,"TEST_REPLAY")):
            return atomic.verify_and_enqueue_publication(**args)

    def counts(self):
        return tuple(self.db.execute("SELECT count(*) FROM "+table).fetchone()[0]
            for table in ("rio_v124_consumed","rio_v130_publications"))

    def test_atomic_commit_and_recovery(self):
        self.assertEqual(self.verify(),(True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
        self.assertEqual(self.counts(),(1,1))
        expected=outbox.request(**self.recovery)
        self.assertEqual(outbox.recover_intent(self.db,**self.recovery),
            (True,"PUBLICATION_INTENT_RECOVERED_HOLD",expected))

    def test_reopen_and_idempotent_read(self):
        self.assertTrue(self.verify()[0])
        other=sqlite3.connect(self.f.f.f.r.path)
        try:
            a=outbox.recover_intent(other,**self.recovery)
            self.assertTrue(a[0])
            self.assertEqual(a,outbox.recover_intent(other,**self.recovery))
        finally:
            other.close()

    def test_insert_failure_rolls_back_both(self):
        self.db.execute("""CREATE TRIGGER reject_publication BEFORE INSERT ON rio_v130_publications
            BEGIN SELECT RAISE(ABORT,'test failure'); END""")
        self.db.commit()
        self.assertFalse(self.verify()[0])
        self.assertEqual(self.counts(),(0,0))
        self.assertFalse(self.db.in_transaction)

    def test_missing_outbox_rolls_back_consumption(self):
        self.db.execute("DROP TABLE rio_v130_publications")
        self.db.commit()
        self.assertFalse(self.verify()[0])
        self.assertEqual(self.db.execute("SELECT count(*) FROM rio_v124_consumed").fetchone(),(0,))

    def test_recovery_never_creates_missing_request(self):
        self.assertFalse(outbox.recover_intent(self.db,**self.recovery)[0])
        self.assertEqual(self.counts(),(0,0))

    def test_wrong_predecessor_denied(self):
        self.assertTrue(self.verify()[0])
        self.assertFalse(outbox.recover_intent(self.db,**dict(self.recovery,
            prior_checkpoint_sha256="f"*64))[0])

    def test_consumption_deletion_detected(self):
        self.assertTrue(self.verify()[0])
        self.db.execute("DELETE FROM rio_v124_consumed")
        self.db.commit()
        self.assertEqual(outbox.recover_intent(self.db,**self.recovery)[1],
            "PUBLICATION_CONSUMPTION_DIVERGENCE")

    def test_outbox_update_and_delete_denied(self):
        self.assertTrue(self.verify()[0])
        for sql in ("UPDATE rio_v130_publications SET request_json='{}'",
                    "DELETE FROM rio_v130_publications"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()
        self.assertEqual(self.counts(),(1,1))

    def test_execution_denied(self):
        self.assertFalse(atomic.execution_permitted())
        self.assertFalse(outbox.execution_permitted())
