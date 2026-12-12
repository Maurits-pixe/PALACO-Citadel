import sqlite3
import unittest
from unittest.mock import patch
import test_visitcard_v152_source_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v163_evidence_journal as journal

class EvidenceJournalTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SourceAdmissionTests("test_authentic_source_admission")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.r.f.db

    def record(self):
        return self.db.execute("SELECT sequence,identity,challenge,receipt_sha256,request_sha256,global_sha256 FROM main.rio_v163_evidence").fetchone()

    def inspect(self,record):
        return journal.inspect(self.db,**dict(zip(("sequence","identity","challenge",
            "receipt_sha256","request_sha256","expected_global_sha256"),record)))

    def test_atomic_success(self):
        self.assertTrue(self.f.verify()[0])
        self.assertEqual(self.f.r.f.f.counts(),(2,2,1))
        record=self.record()
        self.assertEqual(record[0],2)
        self.assertEqual(self.inspect(record),(True,"VERIFIED_LOCAL_EVIDENCE_JOURNAL_HOLD"))

    def test_wrong_expected_anchor(self):
        self.assertTrue(self.f.verify()[0])
        record=self.record()
        self.assertFalse(self.inspect(record[:-1]+("0"*64,))[0])

    def test_immutable_row(self):
        self.assertTrue(self.f.verify()[0])
        record=self.record()
        for sql in ("UPDATE rio_v163_evidence SET global_sha256='wrong'",
                    "DELETE FROM rio_v163_evidence"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()
        self.assertEqual(self.record(),record)

    def test_append_failure_rolls_back(self):
        with patch.object(admission,"append_evidence",side_effect=ValueError("injected")):
            self.assertFalse(self.f.verify()[0])
        self.f.unchanged()

    def test_failure_after_append_rolls_back_ddl_and_rows(self):
        real=admission.append_evidence
        def fail(*args,**kwargs):
            real(*args,**kwargs)
            raise ValueError("injected after append")
        with patch.object(admission,"append_evidence",side_effect=fail):
            self.assertFalse(self.f.verify()[0])
        self.f.unchanged()
        self.assertIsNone(self.db.execute("SELECT name FROM main.sqlite_schema WHERE name='rio_v163_evidence'").fetchone())

    def test_missing_journal_not_reconstructed(self):
        self.assertTrue(self.f.verify()[0])
        record=self.record()
        self.db.execute("DROP TABLE rio_v163_evidence")
        self.db.commit()
        self.assertFalse(self.inspect(record)[0])
        self.assertIsNone(self.db.execute("SELECT name FROM main.sqlite_schema WHERE name='rio_v163_evidence'").fetchone())

    def test_execution_denied(self):
        self.assertFalse(journal.execution_permitted())
