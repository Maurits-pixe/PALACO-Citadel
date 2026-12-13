"""Real Ed25519 rotation and persistent quarantine reconciliation."""
import copy
import sqlite3
import unittest
from contextlib import closing
import test_visitcard_v183_recovery_quarantine as quarantine_fixture
import test_visitcard_v191_quarantine_succession as succession_fixture
import visitcard_v192_rotated_quarantine_checkpoint as checkpoint
import visitcard_v190_quarantine_succession as succession
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class RotatedCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f=quarantine_fixture.RecoveryQuarantineTests("test_authentic_recovery_remains_quarantined")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.identity=self.f.identity
        self.marker=self.f.f.config["marker_pin"]
        self.history=self.f.first()
        self.s=succession_fixture.QuarantineSuccessionTests("test_authentic_two_generation_succession")
        self.s.setUp()
        self.s.identity=self.identity
        self.s.marker=self.marker
        first=self.s.event(1,succession.GENESIS,self.s.initial,self.s.second)
        second=self.s.event(2,_digest(first),self.s.second,self.s.third)
        self.lineage=[first,second]
        self.groups=[self.s.initial,self.s.second,self.s.third]
        self.config=dict(initial_keys=self.s.public(self.s.initial),
            expected_initial_roster_sha256=roster(self.s.public(self.s.initial)),
            history=self.lineage,previous_history=[first],
            expected_history_sha256=_digest(self.lineage),
            expected_previous_history_sha256=_digest([first]),
            expected_current_roster_sha256=roster(self.s.public(self.s.third)))
        self.old=self.envelope([],1)
        self.current=self.envelope(self.history,2)

    def envelope(self,history,generation,signer=None):
        p=checkpoint.subject(identity=self.identity,marker_pin=self.marker,history=history,
            generation=generation,succession_prefix=self.lineage[:generation],
            witness_keys=self.s.public(self.groups[generation]))
        return self.s.envelope(p,checkpoint.DOMAIN,
            self.groups[generation] if signer is None else signer)

    def args(self):
        return dict(identity=self.identity,marker_pin=self.marker,succession_config=self.config,
            history=self.history,previous_history=[],checkpoint=self.current,
            expected_checkpoint_sha256=_digest(self.current),previous_checkpoint=self.old,
            expected_previous_sha256=_digest(self.old),previous_generation=1)

    def verify(self,**changes):
        result=checkpoint.inspect(db=self.db,**dict(self.args(),**changes))
        self.assertFalse(self.db.in_transaction)
        return result

    def test_authentic_rotated_checkpoint(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_ROTATED_QUARANTINED_HOLD"))

    def test_genesis_historical_checkpoint(self):
        cfg=dict(self.config,previous_history=[],expected_previous_history_sha256=_digest([]))
        old=self.envelope([],0)
        self.assertTrue(self.verify(succession_config=cfg,previous_generation=0,
            previous_checkpoint=old,expected_previous_sha256=_digest(old))[0])

    def test_retired_signers_cannot_sign_current(self):
        env=self.envelope(self.history,2,self.s.second)
        self.assertFalse(self.verify(checkpoint=env,expected_checkpoint_sha256=_digest(env))[0])

    def test_authentic_old_checkpoint_cannot_be_current(self):
        env=self.envelope(self.history,1)
        self.assertFalse(self.verify(checkpoint=env,expected_checkpoint_sha256=_digest(env))[0])

    def test_current_signers_cannot_sign_historical(self):
        env=self.envelope([],1,self.s.third)
        self.assertFalse(self.verify(previous_checkpoint=env,expected_previous_sha256=_digest(env))[0])

    def test_generation_below_external_floor(self):
        env=self.envelope([],0)
        self.assertEqual(self.verify(previous_generation=0,previous_checkpoint=env,
            expected_previous_sha256=_digest(env)),(False,"QUARANTINE_CHECKPOINT_GENERATION_DIVERGENCE"))

    def test_future_generation(self):
        self.assertEqual(self.verify(previous_generation=3),
            (False,"QUARANTINE_CHECKPOINT_GENERATION_DIVERGENCE"))

    def test_boolean_generation(self):
        self.assertFalse(self.verify(previous_generation=True)[0])

    def test_retired_name_conflicts_with_reserved_domain(self):
        self.assertEqual(self.verify(reserved_names=["initial-a"]),
            (False,"QUARANTINE_HISTORICAL_WITNESS_REUSE"))

    def test_retired_public_key_conflicts_with_reserved_domain(self):
        key=self.s.public(self.s.second)["second-a"]
        self.assertEqual(self.verify(reserved_public_keys=[key]),
            (False,"QUARANTINE_HISTORICAL_WITNESS_REUSE"))

    def test_current_key_conflicts_with_reserved_domain(self):
        key=self.s.public(self.s.third)["third-a"]
        self.assertEqual(self.verify(reserved_public_keys=[key]),
            (False,"QUARANTINE_HISTORICAL_WITNESS_REUSE"))

    def test_invalid_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=[b"x"]),
            (False,"QUARANTINE_RESERVED_ROSTER_INVALID"))

    def test_missing_succession(self):
        self.assertEqual(self.verify(succession_config=None),(False,"QUARANTINE_SUCCESSION_REQUIRED"))

    def test_stale_succession_against_current_pin(self):
        cfg=dict(self.config,history=self.lineage[:1])
        self.assertFalse(self.verify(succession_config=cfg)[0])

    def test_forged_current_signature_with_new_pin(self):
        env=copy.deepcopy(self.current)
        env["signatures"]["third-a"]=env["signatures"]["third-b"]
        self.assertFalse(self.verify(checkpoint=env,expected_checkpoint_sha256=_digest(env))[0])

    def test_wrong_predecessor_pin(self):
        self.assertFalse(self.verify(expected_previous_sha256="0"*64)[0])

    def test_signed_history_rollback(self):
        old=self.envelope(self.history,1)
        current=self.envelope([],2)
        self.assertEqual(self.verify(history=[],previous_history=self.history,
            checkpoint=current,expected_checkpoint_sha256=_digest(current),
            previous_checkpoint=old,expected_previous_sha256=_digest(old)),
            (False,"QUARANTINE_CHECKPOINT_PREFIX_DIVERGENCE"))

    def test_local_history_removal(self):
        self.db.execute("DROP TRIGGER main.rio_v182_no_delete")
        self.db.execute("DELETE FROM main.rio_v182_recovery_quarantine")
        self.db.commit()
        self.assertEqual(self.verify(),(False,"QUARANTINE_CHECKPOINT_LOCAL_DIVERGENCE"))

    def test_persistent_reopen(self):
        with closing(sqlite3.connect(self.f.f.c.f.path)) as reopened:
            self.assertEqual(checkpoint.inspect(db=reopened,**self.args()),
                (True,"VERIFIED_ROTATED_QUARANTINED_HOLD"))

    def test_transaction_ownership(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertTrue(checkpoint.verify_in_transaction(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
            self.assertFalse(checkpoint.inspect(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(checkpoint.execution_permitted())
