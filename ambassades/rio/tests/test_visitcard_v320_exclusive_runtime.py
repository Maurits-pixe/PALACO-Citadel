"""Signed activation, per-event permits and exclusion of ordinary old writers."""
import sqlite3
import unittest
import test_visitcard_v319_runtime_enforcement as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v319_runtime_enforcement as old
import visitcard_v320_exclusive_runtime as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class ExclusiveRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.RuntimeEnforcementTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.f.migrate()
        self.writer=helpers.pair("writer320")

    def args(self,count=0,head=old.ZERO):
        keys=public.public(self.writer)
        return dict(self.f.args(count,head),writer_keys=keys,writer_roster_pin=roster(keys))

    def activation(self,**changes):
        a=self.args()
        p=candidate.prepare_activation(**a)
        p.update(changes)
        raw=_canonical(sign(p,self.writer,candidate.DOMAIN))
        self.pin=_hash(raw)
        return candidate.activate(**a,activation_raw=raw,expected_activation_sha256=self.pin)

    def activate(self):
        self.assertEqual(self.activation(),(True,candidate.ACTIVATED))

    def event(self):
        p=old.prepare(**self.f.args())
        return _canonical(sign(p,self.f.f.f.private,old.DOMAIN))

    def write(self,raw=None,**changes):
        a=self.args()
        raw=self.event() if raw is None else raw
        p=candidate.permit_subject(activation_pin=self.pin,
            federation_id=a["config"]["publication"]["config"]["source"]["config"]["ledger"]["federation_id"],
            sequence=1,previous_head=old.ZERO,kind="ISSUE",event_pin=_hash(raw),
            publication_head=a["config"]["publication"]["expected_head"],writer_keys=a["writer_keys"])
        p.update(changes)
        permit=_canonical(sign(p,self.writer,candidate.WRITE))
        return candidate.record(**a,kind="ISSUE",raw=raw,expected_sha256=_hash(raw),
            permit_raw=permit,expected_permit_sha256=_hash(permit),expected_activation_sha256=self.pin)

    def test_activation_and_permitted_write(self):
        self.activate()
        ok,status,end=self.write()
        self.assertEqual((ok,status),(True,old.ISSUED))
        self.assertEqual(candidate.inspect(**self.args(1,end),
            expected_activation_sha256=self.pin),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_old_writer_blocked(self):
        self.activate()
        raw=self.event()
        self.assertFalse(old.record(**self.f.args(),kind="ISSUE",raw=raw,expected_sha256=_hash(raw))[0])

    def test_raw_insert_blocked(self):
        self.activate()
        with self.assertRaises(sqlite3.Error):
            self.db.execute("INSERT INTO main."+old.TABLE+" VALUES(1,'x','ISSUE','x','x',x'00')")
        self.db.rollback()

    def test_bad_signed_activation_rollback(self):
        self.assertFalse(self.activation(schema_sha256="f"*64)[0])
        self.assertIsNone(self.db.execute("SELECT name FROM main.sqlite_master WHERE name=?",
            (candidate.ATTEST,)).fetchone())
        self.f.issue()

    def test_schema_mutation_detected(self):
        self.activate()
        self.db.execute("DROP TRIGGER main."+old.TABLE+"_v320_gate")
        self.assertFalse(candidate.inspect(**self.args(),expected_activation_sha256=self.pin)[0])

    def test_wrong_activation_pin(self):
        self.activate()
        self.assertFalse(candidate.inspect(**self.args(),expected_activation_sha256="f"*64)[0])

    def test_wrong_permit_event(self):
        self.activate()
        self.assertFalse(self.write(event_sha256="f"*64)[0])
        self.assertEqual(self.db.execute("SELECT count(*) FROM main."+candidate.PERMITS).fetchone()[0],0)

    def test_wrong_permit_scope(self):
        self.activate()
        self.assertFalse(self.write(authorization="ALLOW")[0])

    def test_writer_cannot_be_migration_authority(self):
        self.writer=self.f.authority
        with self.assertRaises(ValueError):
            candidate.prepare_activation(**self.args())

    def test_activation_metadata_immutable(self):
        self.activate()
        with self.assertRaises(sqlite3.Error):
            self.db.execute("DELETE FROM main."+candidate.ATTEST)
        self.db.rollback()

    def test_gate_removed_after_write(self):
        self.activate()
        self.assertTrue(self.write()[0])
        with self.assertRaises(sqlite3.Error):
            self.db.execute("INSERT INTO main."+candidate.PERMITS+" VALUES(2,'x',x'00')")
        self.db.rollback()

    def test_prepare_rolls_back_schema(self):
        before=tuple(self.db.iterdump())
        candidate.prepare_activation(**self.args())
        self.assertEqual(tuple(self.db.iterdump()),before)

    def test_caller_transaction_untouched(self):
        self.db.execute("BEGIN")
        with self.assertRaises(ValueError):
            candidate.prepare_activation(**self.args())
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
