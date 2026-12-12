import sqlite3
import unittest
from unittest.mock import patch
import test_visitcard_v119_incident_registry as registry_fixture
import test_visitcard_v118_quarantine_gate as custody_fixture
import visitcard_v120_recovery_gate as recovery
import visitcard_v118_quarantine_gate as custody
from visitcard_v74_trusted_time import _digest

class RecoveryGateTests(unittest.TestCase):
    def setUp(self):
        self.r=registry_fixture.IncidentRegistryTests("test_empty_registry")
        self.r.setUp()
        self.addCleanup(self.r.doCleanups)
        self.c=custody_fixture.QuarantineGateTests("test_valid_empty_ledger_reaches_replay")
        self.c.setUp()
        self.c.f=self.r.f
        self.c.params["snapshot_succession"]=self.r.f.succession
        self.c.sign()
        self.args=dict(incident_db=self.r.db,replay_parameters=self.c.params,
            previous_ledger=[],pinned_previous_sha256=self.r.empty,
            pinned_ledger_sha256=self.r.empty,custody_keys=self.c.keys,
            custody_signatures=self.c.signatures)

    def verify(self,calls=0,side_effect=None,**changes):
        args=dict(self.args)
        args.update(changes)
        with patch.object(custody,"verify_rotated_attested_replay",
                return_value=(True,"TEST_REPLAY"),side_effect=side_effect) as mock:
            result=recovery.verify_recovered_replay(**args)
            self.assertEqual(mock.call_count,calls)
        return result

    def test_empty_registry_and_signed_custody(self):
        self.assertEqual(self.verify(1),(True,"TEST_REPLAY"))

    def test_committed_incident_blocks(self):
        self.assertTrue(self.r.append()[0])
        self.assertEqual(self.verify(pinned_ledger_sha256=self.r.full),
            (False,"RECOVERY_AUTHENTIC_SNAPSHOT_CONFLICT_QUARANTINED"))

    def test_stale_empty_pin_blocks(self):
        self.assertTrue(self.r.append()[0])
        self.assertFalse(self.verify()[0])

    def test_database_replacement_detected_by_external_pin(self):
        self.assertTrue(self.r.append()[0])
        other=sqlite3.connect(":memory:")
        try:
            registry_fixture.registry.initialize(other)
            self.assertFalse(self.verify(incident_db=other,pinned_ledger_sha256=self.r.full)[0])
        finally:
            other.close()

    def test_missing_database_schema(self):
        other=sqlite3.connect(":memory:")
        try:
            self.assertFalse(self.verify(incident_db=other)[0])
        finally:
            other.close()

    def test_bad_custody_signature(self):
        self.c.signatures["custody-a"]=self.c.signatures["custody-b"]
        self.assertFalse(self.verify()[0])

    def test_concurrent_incident_invalidates_success(self):
        def commit_during_replay(**kwargs):
            other=sqlite3.connect(self.r.path)
            try:
                self.assertTrue(self.r.append(other)[0])
            finally:
                other.close()
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(1,side_effect=commit_during_replay),
            (False,"RECOVERY_STATE_CHANGED_OR_INVALID"))

    def test_execution_denied(self):
        self.assertFalse(recovery.execution_permitted())
