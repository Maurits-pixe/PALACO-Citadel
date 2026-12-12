"""Real signed recovery evidence and SQLite; historical replay remains isolated."""
import copy
import sqlite3
import unittest
import test_visitcard_v177_atomic_active as fixture
import visitcard_v180_recovery_authority as recovery

from visitcard_v74_trusted_time import _digest

class RecoveryAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.AtomicActiveTests("test_active_atomic_commit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.c=self.f.c
        self.db=self.f.db
        self.private,self.keys=self.c.roster("recovery")
        self.config=dict(identity=self.c.identity,marker_pin=self.c.marker,
            incident_pin="7"*64,highwater_config=self.f.hw,
            state_config=self.f.external,activation_config=self.c.ac,
            checkpoint_config=self.c.cp,transition_config=self.f.transition,
            recovery_keys=self.keys)
        self.sign()

    def sign(self):
        c=self.config
        p=recovery.subject(identity=c["identity"],marker_pin=c["marker_pin"],
            state_pin=c["state_config"]["expected_state_sha256"],
            activation_pin=c["activation_config"]["expected_activation_sha256"],
            checkpoint_pin=c["checkpoint_config"]["pinned_checkpoint_sha256"],
            highwater_pin=c["highwater_config"]["pinned_checkpoint_sha256"],
            transition_pin=c["transition_config"]["expected_transition_sha256"],
            incident_pin=c["incident_pin"],count=len(c["highwater_config"]["history"]),
            recovery_keys=c["recovery_keys"])
        env=self.c.envelope(p,recovery.DOMAIN,self.private)
        c.update(recovery=env,expected_recovery_sha256=_digest(env))

    def verify(self,**changes):
        args=dict(self.config,**changes)
        verdict=recovery.verify_recovery(db=self.db,**args)
        self.assertFalse(self.db.in_transaction)
        return verdict

    def test_authentic_twelve_witness_recovery(self):
        c=self.config
        groups=(self.keys,c["highwater_config"]["witness_keys"],c["state_config"]["state_keys"],
            c["activation_config"]["activation_keys"],c["checkpoint_config"]["witness_keys"],
            c["transition_config"]["transition_keys"])
        self.assertEqual(len({k for g in groups for k in g.values()}),12)
        self.assertEqual(self.verify(),(True,"VERIFIED_RECOVERY_DECISION_INFORMATIONAL_HOLD"))
        self.f.unchanged()

    def test_wrong_recovery_pin(self):
        self.assertFalse(self.verify(expected_recovery_sha256="0"*64)[0])

    def test_wrong_incident_pin(self):
        self.assertFalse(self.verify(incident_pin="0"*64)[0])

    def test_missing_recovery(self):
        self.assertFalse(self.verify(recovery=None)[0])

    def test_forged_signature_with_recomputed_pin(self):
        env=copy.deepcopy(self.config["recovery"])
        env["signatures"]["recovery-a"]=env["signatures"]["recovery-b"]
        self.assertFalse(self.verify(recovery=env,expected_recovery_sha256=_digest(env))[0])

    def test_recovery_state_key_reuse_even_if_signed(self):
        self.private=self.c.state_private
        self.config["recovery_keys"]=self.c.state_keys
        self.sign()
        self.assertEqual(self.verify(),(False,"RECOVERY_WITNESS_REUSE"))

    def test_recovery_highwater_key_reuse_under_different_names(self):
        self.private["recovery-a"]=self.f.base.private["hw-a"]
        self.keys["recovery-a"]=self.f.base.keys["hw-a"]
        self.sign()
        self.assertEqual(self.verify(),(False,"RECOVERY_WITNESS_REUSE"))

    def test_missing_checkpoint_configuration(self):
        self.assertFalse(self.verify(checkpoint_config=None)[0])

    def test_missing_transition_configuration(self):
        self.assertFalse(self.verify(transition_config=None)[0])

    def test_removed_journal(self):
        self.db.execute("DROP TABLE main.rio_v163_evidence")
        self.db.commit()
        self.assertFalse(self.verify()[0])

    def test_consumption_divergence(self):
        self.db.execute("DELETE FROM main.rio_v124_consumed WHERE challenge=?",
            (self.f.history[-1]["challenge"],))
        self.db.commit()
        self.assertFalse(self.verify()[0])

    def test_stale_recovery_after_new_commit(self):
        self.assertTrue(self.f.verify()[0])
        self.assertFalse(self.verify()[0])

    def test_reopened_registry(self):
        self.db.close()
        self.db=sqlite3.connect(self.c.f.path)
        self.c.f.db=self.db
        self.assertTrue(self.verify()[0])

    def test_caller_owned_transaction_preserved(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertTrue(recovery.verify_recovery_in_transaction(db=self.db,**self.config)[0])
            self.assertTrue(self.db.in_transaction)
            self.assertFalse(recovery.verify_recovery(db=self.db,**self.config)[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(recovery.execution_permitted())
