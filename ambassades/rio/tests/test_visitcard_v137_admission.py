"""Real signed publication history and SQLite; downstream replay is isolated."""
import sqlite3
import unittest
from unittest.mock import patch
import test_visitcard_v133_publication_ack as fixture
import visitcard_v136_atomic_admission as atomic
import visitcard_v134_publication_conflicts as conflicts
import visitcard_v118_quarantine_gate as custody
from visitcard_v74_trusted_time import _digest

class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.PublicationAckTests("test_authentic_ack_and_idempotence")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        conflicts.initialize(self.db)
        self.assertTrue(self.f.verify()[0])
        self.base=self.f.f.f
        self.base.advance()
        self.admission=dict(ack_keys=self.f.keys,pinned_conflict_sha256=_digest([]),
            pinned_receipt_history_sha256=_digest([self.f.pin]),
            checkpoint_pins=[self.base.anchor["pinned_checkpoint_sha256"],
                             self.f.highwater["pinned_checkpoint_sha256"]])

    def verify(self,**changes):
        args=dict(self.base.f.args,highwater=self.f.highwater,
                  publication_admission=self.admission)
        args.update(changes)
        with patch.object(custody,"verify_rotated_attested_replay",
                return_value=(True,"TEST_REPLAY")):
            return atomic.verify_admitted_publication(**args)

    def counts(self):
        return tuple(self.db.execute("SELECT count(*) FROM "+table).fetchone()[0]
            for table in ("rio_v124_consumed","rio_v130_publications","rio_v132_ack"))

    def test_complete_history_admits_next_consumption(self):
        self.assertEqual(self.verify(),(True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
        self.assertEqual(self.counts(),(2,2,1))

    def test_missing_ack_denied(self):
        self.db.execute("DROP TRIGGER rio_v132_no_delete")
        self.db.execute("DELETE FROM rio_v132_ack")
        self.db.commit()
        self.assertEqual(self.verify(),(False,"ADMISSION_PUBLICATION_HISTORY_INCOMPLETE"))
        self.assertEqual(self.counts(),(1,1,0))

    def test_missing_outbox_denied(self):
        self.db.execute("DROP TRIGGER rio_v130_no_delete")
        self.db.execute("DELETE FROM rio_v130_publications")
        self.db.commit()
        self.assertEqual(self.verify(),(False,"ADMISSION_PUBLICATION_HISTORY_INCOMPLETE"))

    def test_wrong_checkpoint_chain_denied(self):
        self.admission["checkpoint_pins"][0]="0"*64
        self.assertEqual(self.verify(),(False,"ADMISSION_OUTBOX_DIVERGENCE"))

    def test_wrong_receipt_history_pin_denied(self):
        self.admission["pinned_receipt_history_sha256"]="0"*64
        self.assertEqual(self.verify(),(False,"ADMISSION_RECEIPT_HISTORY_PIN_MISMATCH"))

    def test_wrong_conflict_pin_denied(self):
        self.admission["pinned_conflict_sha256"]="0"*64
        self.assertEqual(self.verify(),(False,"ADMISSION_CONFLICT_PIN_MISMATCH"))

    def test_missing_conflict_table_denied(self):
        self.db.execute("DROP TABLE rio_v134_conflicts")
        self.db.commit()
        self.assertFalse(self.verify()[0])
        self.assertEqual(self.counts(),(1,1,1))

    def test_wrong_ack_roster_denied(self):
        self.admission["ack_keys"]=self.f.highwater["witness_keys"]
        self.assertEqual(self.verify(),(False,"ADMISSION_WITNESS_REUSE"))

    def test_ack_mutation_denied(self):
        self.db.execute("DROP TRIGGER rio_v132_no_update")
        self.db.execute("UPDATE rio_v132_ack SET ack_sha256=?",("0"*64,))
        self.db.commit()
        self.assertEqual(self.verify(),(False,"ADMISSION_ACK_DIVERGENCE"))

    def test_execution_denied(self):
        self.assertFalse(atomic.execution_permitted())
