"""Signed recovery quarantine regressions; historical replay remains isolated."""
import sqlite3
import unittest
from contextlib import closing
import test_visitcard_v181_recovery_authority as fixture
import visitcard_v182_recovery_quarantine as quarantine
from visitcard_v74_trusted_time import _digest

class RecoveryQuarantineTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RecoveryAuthorityTests("test_authentic_twelve_witness_recovery")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.identity=self.f.config["identity"]
        quarantine.initialize(self.db,identity=self.identity)
        self.empty=_digest([])

    def history(self):
        return quarantine._read(self.db,self.identity)

    def record(self,pin=None,**changes):
        config=dict(self.f.config,**changes)
        verdict=quarantine.record_reconciled_incident(db=self.db,
            expected_history_sha256=self.empty if pin is None else pin,**config)
        self.assertFalse(self.db.in_transaction)
        return verdict

    def inspect(self,pin):
        verdict=quarantine.inspect(db=self.db,identity=self.identity,expected_history_sha256=pin)
        self.assertFalse(self.db.in_transaction)
        return verdict

    def first(self):
        self.assertEqual(self.record(),(True,"RECOVERY_RECORDED_QUARANTINED_HOLD"))
        rows=self.history()
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["previous_sha256"],quarantine.GENESIS)
        self.assertEqual(rows[0]["incident_sha256"],self.f.config["incident_pin"])
        self.assertEqual(rows[0]["recovery_sha256"],self.f.config["expected_recovery_sha256"])
        return rows

    def test_explicit_empty_registry(self):
        self.assertEqual(self.inspect(self.empty),(True,"VERIFIED_EMPTY_QUARANTINE_HOLD"))

    def test_authentic_recovery_remains_quarantined(self):
        rows=self.first()
        self.assertEqual(self.inspect(_digest(rows)),(True,"VERIFIED_QUARANTINED_HOLD"))
        self.assertFalse(quarantine.execution_permitted())

    def test_idempotent_recovery(self):
        rows=self.first()
        self.assertEqual(self.record(_digest(rows)),
            (True,"INCIDENT_ALREADY_RECONCILED_QUARANTINED_HOLD"))
        self.assertEqual(self.history(),rows)

    def test_authentic_second_incident_extends_chain(self):
        rows=self.first()
        self.f.config["incident_pin"]="8"*64
        self.f.sign()
        self.assertEqual(self.record(_digest(rows)),(True,"RECOVERY_RECORDED_QUARANTINED_HOLD"))
        extended=self.history()
        self.assertEqual(extended[:1],rows)
        self.assertEqual(extended[1]["previous_sha256"],rows[0]["entry_sha256"])
        self.assertEqual(self.inspect(_digest(extended)),(True,"VERIFIED_QUARANTINED_HOLD"))
        self.assertFalse(self.inspect(_digest(rows))[0])

    def test_authentic_conflicting_recovery_not_overwritten(self):
        rows=self.first()
        self.f.private,self.f.keys=self.f.c.roster("replacement-recovery")
        self.f.config["recovery_keys"]=self.f.keys
        self.f.sign()
        self.assertEqual(self.record(_digest(rows)),(False,"CONFLICTING_RECOVERY_DECISION"))
        self.assertEqual(self.history(),rows)

    def test_wrong_external_history_pin(self):
        self.assertEqual(self.record("f"*64),(False,"QUARANTINE_HISTORY_PIN_MISMATCH"))
        self.assertEqual(self.history(),[])

    def test_wrong_recovery_pin_does_not_append(self):
        self.assertFalse(self.record(expected_recovery_sha256="0"*64)[0])
        self.assertEqual(self.history(),[])

    def test_update_and_delete_denied(self):
        rows=self.first()
        for sql in ("UPDATE main.rio_v182_recovery_quarantine SET sequence=9",
                    "DELETE FROM main.rio_v182_recovery_quarantine"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()
        self.assertEqual(self.history(),rows)

    def test_privileged_deletion_detected_by_external_pin(self):
        rows=self.first()
        self.db.execute("DROP TRIGGER main.rio_v182_no_delete")
        self.db.execute("DELETE FROM main.rio_v182_recovery_quarantine")
        self.db.commit()
        self.assertEqual(self.inspect(_digest(rows)),(False,"QUARANTINE_HISTORY_PIN_MISMATCH"))

    def test_privileged_entry_rewrite_detected(self):
        rows=self.first()
        self.db.execute("DROP TRIGGER main.rio_v182_no_update")
        self.db.execute("UPDATE main.rio_v182_recovery_quarantine SET recovery_sha256=?",("0"*64,))
        self.db.commit()
        self.assertFalse(self.inspect(_digest(rows))[0])

    def test_missing_register_not_recreated_by_inspect(self):
        rows=self.first()
        self.db.execute("DROP TABLE main.rio_v182_recovery_quarantine")
        self.db.commit()
        self.assertFalse(self.inspect(_digest(rows))[0])
        self.assertEqual(self.db.execute("SELECT count(*) FROM main.sqlite_schema WHERE name=?",
            (quarantine.TABLE,)).fetchone(),(0,))

    def test_backup_rollback_detected(self):
        with closing(sqlite3.connect(":memory:")) as older:
            self.db.backup(older)
            rows=self.first()
            self.assertEqual(quarantine.inspect(db=older,identity=self.identity,
                expected_history_sha256=_digest(rows)),(False,"QUARANTINE_HISTORY_PIN_MISMATCH"))

    def test_storage_failure_is_atomic(self):
        self.db.execute("CREATE TRIGGER reject_quarantine BEFORE INSERT ON rio_v182_recovery_quarantine BEGIN SELECT RAISE(ABORT,'test failure'); END")
        self.db.commit()
        self.assertFalse(self.record()[0])
        self.assertEqual(self.history(),[])
        self.f.f.unchanged()

    def test_reopened_registry(self):
        rows=self.first()
        with closing(sqlite3.connect(self.f.c.f.path)) as reopened:
            self.assertEqual(quarantine.inspect(db=reopened,identity=self.identity,
                expected_history_sha256=_digest(rows)),(True,"VERIFIED_QUARANTINED_HOLD"))

    def test_initialization_does_not_erase_history(self):
        rows=self.first()
        quarantine.initialize(self.db,identity=self.identity)
        self.assertEqual(self.history(),rows)

    def test_execution_permanently_denied(self):
        self.assertFalse(quarantine.execution_permitted())
