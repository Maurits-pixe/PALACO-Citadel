"""Atomic migration, frozen legacy table, and new writer continuity."""
import sqlite3
import unittest
from unittest.mock import patch
import test_visitcard_v318_challenge_recovery as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v318_challenge_recovery as legacy
import visitcard_v319_runtime_enforcement as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class RuntimeEnforcementTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.ChallengeRecoveryTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.authority=helpers.pair("migration319")

    def migration(self,count=0,head=candidate.ZERO,**changes):
        a=self.f.args(count,head)
        ak=public.public(self.authority)
        p=candidate.migration_subject(federation_id=a["config"]["publication"]["config"]["source"]["config"]["ledger"]["federation_id"],
            count=count,head=head,issuer_roster_pin=a["issuer_roster_pin"],
            cancellation_roster_pin=a["cancellation_roster_pin"],authority_keys=ak)
        p.update(changes)
        raw=_canonical(sign(p,self.authority,candidate.MIGRATION_DOMAIN))
        self.pin=_hash(raw)
        return dict(a,authority_keys=ak,authority_roster_pin=roster(ak),
                    migration_raw=raw,expected_migration_sha256=self.pin)

    def args(self,count=0,head=candidate.ZERO):
        ak=public.public(self.authority)
        return dict(self.f.args(count,head),authority_keys=ak,
                    authority_roster_pin=roster(ak),expected_migration_sha256=self.pin)

    def migrate(self,count=0,head=candidate.ZERO):
        a=self.migration(count,head)
        self.assertEqual(candidate.migrate(**a),(True,candidate.MIGRATED))
        return a

    def issue(self,count=0,head=candidate.ZERO):
        a=self.args(count,head)
        p=candidate.prepare(**a)
        raw=_canonical(sign(p,self.f.f.private,candidate.DOMAIN))
        result=candidate.record(**a,kind="ISSUE",raw=raw,expected_sha256=_hash(raw))
        self.assertEqual(result[:2],(True,candidate.ISSUED))
        return result[2]

    def test_empty_migration_new_issue(self):
        self.migrate()
        self.issue()
        self.assertFalse(candidate.execution_permitted())

    def test_pending_issue_migrates_and_consumes(self):
        _,first,_=self.f.issue()
        self.migrate(1,first)
        with patch.object(candidate,"_transport",side_effect=lambda r,p,c,d:self.f.f.f.f.response(r,p,c)):
            raw,pin=candidate.collect(**self.args(1,first))
        self.assertEqual(candidate.record(**self.args(1,first),kind="CONSUME",raw=raw,
            expected_sha256=pin)[:2],(True,candidate.CONSUMED))

    def test_legacy_insert_blocked_after_empty_migration(self):
        self.migrate()
        a=self.f.args()
        p=legacy.prepare(**a)
        raw=_canonical(sign(p,self.f.f.private,legacy.DOMAIN))
        self.assertFalse(legacy.record(**a,kind="ISSUE",raw=raw,expected_sha256=_hash(raw))[0])

    def test_legacy_cancel_blocked_after_pending_migration(self):
        _,first,_=self.f.issue()
        self.migrate(1,first)
        _,result=self.f.cancellation(first)
        self.assertFalse(result[0])

    def test_exact_migration_retry(self):
        a=self.migrate()
        self.issue()
        self.assertEqual(candidate.migrate(**a),(True,candidate.MIGRATED))

    def test_invalid_signed_migration_rolls_back(self):
        a=self.migration(legacy_writer="OPEN")
        self.assertFalse(candidate.migrate(**a)[0])
        self.assertIsNone(self.db.execute("SELECT name FROM main.sqlite_master WHERE name=?",
                         (candidate.TABLE,)).fetchone())
        self.f.issue()

    def test_wrong_old_anchor_refused(self):
        self.f.issue()
        self.assertFalse(candidate.migrate(**self.migration())[0])

    def test_migration_authority_cannot_be_issuer(self):
        self.authority=self.f.f.private
        self.assertFalse(candidate.migrate(**self.migration())[0])

    def test_missing_legacy_insert_guard_refused(self):
        self.migrate()
        self.db.execute("DROP TRIGGER main."+candidate.LEGACY+"_freeze_insert")
        with self.assertRaises(ValueError):
            candidate.prepare(**self.args())

    def test_migration_metadata_frozen(self):
        self.migrate()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM main."+candidate.MIGRATION)
        self.db.rollback()

    def test_wrong_external_migration_pin(self):
        self.migrate()
        with self.assertRaises(ValueError):
            candidate.prepare(**dict(self.args(),expected_migration_sha256="f"*64))

    def test_no_migration_no_new_writer(self):
        self.migration()
        with self.assertRaises(ValueError):
            candidate.prepare(**self.args())

    def test_caller_transaction_untouched(self):
        a=self.migration()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.migrate(**a)[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
